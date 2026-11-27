"""The retry of a reset connection with the smaller ClientHello. Everything is local:
a relay resets any ClientHello too large for one packet, as seen on the way to some sites,
and passes smaller ones to a real TLS server."""

import asyncio
import contextlib
import socket
import ssl
import struct
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

import pytest
from OpenSSL import SSL

from app.collectors.base import CollectorResult, RunStatus, run_collector
from app.collectors.http_collector import Chain, HostReport, classic_retry
from app.collectors.targets_collector import Host
from app.collectors.tls_collector import (
    Handshake,
    TlsCollector,
    _client_context,
    problems,
    tcp_handshake,
)
from app.core.classic_tls import CLASSIC_GROUP
from app.core.config import Settings
from app.core.gate import AddressGate
from app.core.http import GuardedTransport, InspectionClient, unverified_context
from app.core.ports import PortCache
from app.models.enums import AssetType
from tests.certs import issue, server_context, tls_server
from tests.conftest import ContextFactory
from tests.core.test_ssrf import ToLocalServer, fake_resolve

NAME = "www.example.com"
IP = "93.184.215.14"
# One packet carries about 1460 bytes; the small offer stays far below this.
LIMIT = 1000


@dataclass
class Relay:
    port: int = 0
    # Size of every ClientHello, in the order received.
    hellos: list[int] = field(default_factory=list)


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    with contextlib.suppress(ConnectionError):
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    writer.close()


@asynccontextmanager
async def picky_relay(upstream: int, limit: int = LIMIT) -> AsyncIterator[Relay]:
    info = Relay()

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        header = await reader.readexactly(5)
        hello = header + await reader.readexactly(int.from_bytes(header[3:5], "big"))
        info.hellos.append(len(hello))
        if len(hello) > limit:
            linger = struct.pack("ii", 1, 0)
            writer.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, linger)
            writer.close()
            return
        up_reader, up_writer = await asyncio.open_connection("127.0.0.1", upstream)
        up_writer.write(hello)
        await asyncio.gather(_pipe(reader, up_writer), _pipe(up_reader, writer))

    async with await asyncio.start_server(handle, "127.0.0.1", 0) as server:
        info.port = server.sockets[0].getsockname()[1]
        yield info


def certificate_context(tmp_path: Path) -> ssl.SSLContext:
    return server_context(tmp_path, issue(NAME, sans=[NAME]))


def collector(port: int) -> TlsCollector:
    async def first(address: str, server_name: str) -> Handshake:
        return await tcp_handshake("127.0.0.1", port, server_name)

    async def again(address: str, server_name: str) -> Handshake:
        return await tcp_handshake("127.0.0.1", port, server_name, classic=True)

    return TlsCollector(
        first,
        classic_connector=again,
        rate_per_s=1000,
        trust_store=lambda: None,
        retry_delay_s=(0, 0),
    )


async def public(host: str, port: int) -> list[str]:
    return [IP]


async def test_a_reset_handshake_is_retried_with_the_small_offer(
    make_context: ContextFactory, tmp_path: Path
) -> None:
    async with (
        tls_server(certificate_context(tmp_path)) as server,
        picky_relay(server.port) as relay,
    ):
        ctx = make_context(target_resolve=public)
        ctx.results["targets"] = CollectorResult(
            artifacts={"hosts": (Host(NAME, AssetType.SUBDOMAIN, (IP,)),)}
        )
        object.__setattr__(ctx, "now", datetime.now(UTC))
        run = await run_collector(collector(relay.port), ctx)
    assert run.status is RunStatus.DONE, run.result.errors
    (record,) = run.result.raw["hosts"]
    assert (record["status"], record["classic_retry"]) == ("ok", True)
    assert (record["group"], record["protocol"]) == ("secp256r1", "TLSv1.3")
    # The first offer is the unchanged large one; there is exactly one retry.
    first, second = relay.hellos
    assert first > LIMIT > second
    # What was agreed on is part of the evidence of every problem found this way.
    assert problems(record)["self_signed"]["classic_key_exchange_retry"] == {
        "protocol": "TLSv1.3",
        "group": "secp256r1",
        "cipher": record["cipher"],
    }


async def test_a_first_handshake_that_works_is_not_marked(
    make_context: ContextFactory, tmp_path: Path
) -> None:
    async with (
        tls_server(certificate_context(tmp_path)) as server,
        picky_relay(server.port, limit=100_000) as relay,
    ):
        ctx = make_context(target_resolve=public)
        record = await collector(relay.port).check(
            ctx, Host(NAME, AssetType.SUBDOMAIN, (IP,)), None
        )
    assert "classic_retry" not in record
    assert len(relay.hellos) == 1 and relay.hellos[0] > LIMIT
    assert "classic_key_exchange_retry" not in problems(record)["self_signed"]


@pytest.mark.parametrize("classic", [False, True])
def test_only_the_retry_offers_one_group(classic: bool) -> None:
    connection = SSL.Connection(_client_context(classic), None)
    connection.set_connect_state()
    with contextlib.suppress(SSL.WantReadError):
        connection.do_handshake()
    assert (len(connection.bio_read(65536)) < LIMIT) is classic
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    wrapped = unverified_context(classic=classic).wrap_bio(incoming, outgoing, server_hostname=NAME)
    with contextlib.suppress(ssl.SSLWantReadError):
        wrapped.do_handshake()
    assert (len(outgoing.read()) < LIMIT) is classic


async def test_the_http_layer_retries_a_reset_connection_once_per_host(tmp_path: Path) -> None:
    async with (
        tls_server(certificate_context(tmp_path)) as server,
        picky_relay(server.port) as relay,
    ):
        gate = AddressGate()

        def guarded(classic: bool) -> GuardedTransport:
            context = unverified_context(classic=classic)
            return GuardedTransport(
                resolve=fake_resolve(IP),
                inner_factory=lambda: ToLocalServer(relay.port, context, []),
                gate=gate,
            )

        client = InspectionClient(
            Settings(http_rate_per_s=1000, http_burst=1000),
            gate,
            guarded(False),
            classic_transport=guarded(True),
            retry_delay_s=(0, 0),
        )
        ports = PortCache()
        try:
            page = await client.fetch(f"https://{NAME}/", ports)
            second = await client.fetch(f"https://{NAME}/.well-known/security.txt", ports)
        finally:
            await client.aclose()
    assert page.status == 200 and second.status == 200
    assert (page.classic_retry, second.classic_retry) == (True, True)
    assert page.protocol == "TLSv1.3" and page.cipher
    # One large offer, then only small ones: the host is not reset again and again.
    assert relay.hellos[0] > LIMIT and all(size < LIMIT for size in relay.hellos[1:])
    assert ports.classic_hosts == {NAME}
    # Even a host whose retry failed too says what was offered.
    assert classic_retry(HostReport(NAME, Chain(), Chain(), None)) == {
        "offered_group": CLASSIC_GROUP,
        "protocol": None,
        "cipher": None,
    }
