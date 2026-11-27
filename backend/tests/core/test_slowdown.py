"""A retried TLS handshake and slower contact with an address that drops connections.

Checked against real sockets on 127.0.0.1.
"""

import asyncio
import socket
import struct
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest

from app.collectors import tls_collector
from app.collectors.base import CollectorResult, run_collector
from app.collectors.targets_collector import Host
from app.collectors.tls_collector import Handshake, TlsCollector, tcp_handshake
from app.core.config import Settings
from app.core.gate import MIN_ATTEMPTS, AddressGate
from app.core.http import GuardedTransport, InspectionClient, unverified_context
from app.core.ports import PortCache
from app.models.enums import AssetType
from tests.certs import issue, server_context, tls_server
from tests.conftest import ContextFactory
from tests.core.test_ssrf import ToLocalServer, fake_resolve

IP = "93.184.215.14"
NAME = "www.example.com"


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while data := await reader.read(16_384):
            writer.write(data)
            await writer.drain()
    except ConnectionError:
        pass
    finally:
        writer.close()


@asynccontextmanager
async def flaky(behaviour: list[str], upstream: int = 0) -> AsyncIterator[tuple[int, list[str]]]:
    """Each connection takes the next behaviour; the last one repeats.

    `reset` sends a TCP reset, `cut` closes cleanly, `alert` refuses the TLS handshake,
    `silent` never answers and `pass` forwards to `upstream`.
    """
    seen: list[str] = []
    release = asyncio.Event()

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        action = behaviour[min(len(seen), len(behaviour) - 1)]
        seen.append(action)
        if action == "pass":
            up_reader, up_writer = await asyncio.open_connection("127.0.0.1", upstream)
            await asyncio.gather(_pipe(reader, up_writer), _pipe(up_reader, writer))
            return
        await reader.read(100)
        if action == "reset":
            sock = writer.get_extra_info("socket")
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        elif action == "alert":
            writer.write(b"\x15\x03\x03\x00\x02\x02\x28")
        elif action == "silent":
            await release.wait()
        writer.close()

    listening = await asyncio.start_server(handle, "127.0.0.1", 0)
    try:
        yield listening.sockets[0].getsockname()[1], seen
    finally:
        release.set()
        listening.close()


async def inspect_tls(
    make_context: ContextFactory,
    tmp_path: Path,
    behaviour: list[str],
    *,
    handshake_timeout_s: float = 2.0,
) -> tuple[dict[str, Any], list[str]]:
    leaf = issue(NAME, sans=[NAME])
    async with (
        tls_server(server_context(tmp_path, leaf)) as server,
        flaky(behaviour, server.port) as (port, seen),
    ):

        async def connect(address: str, server_name: str) -> Handshake:
            return await tcp_handshake(
                "127.0.0.1", port, server_name, handshake_timeout_s=handshake_timeout_s
            )

        ctx = make_context(target_resolve=fake_resolve(IP))
        object.__setattr__(ctx, "now", datetime.now(UTC))
        host = Host(NAME, AssetType.SUBDOMAIN, (IP,))
        ctx.results["targets"] = CollectorResult(artifacts={"hosts": (host,)})
        collector = TlsCollector(
            connect, rate_per_s=1000, trust_store=lambda: None, retry_delay_s=(0.01, 0.02)
        )
        run = await run_collector(collector, ctx)
        assert run.result.errors == []
        (record,) = run.result.raw["hosts"]
        return record, seen


@pytest.mark.parametrize("failure", ["reset", "cut"])
async def test_a_dropped_handshake_is_tried_once_more(
    make_context: ContextFactory, tmp_path: Path, failure: str
) -> None:
    record, seen = await inspect_tls(make_context, tmp_path, [failure, "pass"])
    assert (record["status"], seen) == ("ok", [failure, "pass"])


@pytest.mark.parametrize(
    ("failure", "status"), [("reset", "unreachable"), ("cut", "handshake_failed")]
)
async def test_there_is_only_one_retry(
    make_context: ContextFactory, tmp_path: Path, failure: str, status: str
) -> None:
    record, seen = await inspect_tls(make_context, tmp_path, [failure])
    assert (record["status"], seen) == (status, [failure, failure])
    # A cut handshake says nothing lasting about the site.
    assert record.get("incomplete", False) is (status == "handshake_failed")


async def test_a_completed_handshake_is_not_repeated(
    make_context: ContextFactory, tmp_path: Path
) -> None:
    record, seen = await inspect_tls(make_context, tmp_path, ["pass"])
    assert (record["status"], seen) == ("ok", ["pass"])


async def test_a_tls_alert_is_an_answer_and_not_retried(
    make_context: ContextFactory, tmp_path: Path
) -> None:
    record, seen = await inspect_tls(make_context, tmp_path, ["alert", "pass"])
    assert (record["status"], seen) == ("handshake_failed", ["alert"])
    assert "incomplete" not in record


async def test_a_silent_handshake_is_not_retried(
    make_context: ContextFactory, tmp_path: Path
) -> None:
    record, seen = await inspect_tls(
        make_context, tmp_path, ["silent", "pass"], handshake_timeout_s=0.1
    )
    assert (record["status"], seen) == ("handshake_failed", ["silent"])
    assert record["incomplete"] is True


def test_the_retry_waits_one_to_two_seconds() -> None:
    assert tls_collector._RETRY_DELAY_S == (1.0, 2.0)


@pytest.mark.parametrize(
    ("dropped", "attempts", "limit"),
    [
        # Too few attempts to tell.
        (5, MIN_ATTEMPTS - 1, 3),
        # Exactly a tenth is not more than a tenth.
        (1, 10, 3),
        (2, 10, 1),
        (3, 30, 3),
        (4, 30, 1),
    ],
)
def test_more_than_a_tenth_dropped_slows_an_address_down(
    dropped: int, attempts: int, limit: int
) -> None:
    gate = AddressGate()
    gate.allow(IP, 3)
    # The drops come last, so the share is only passed at the end.
    for index in range(attempts):
        gate.record(IP, dropped=index >= attempts - dropped)
    assert gate.limit(IP) == limit
    assert gate.limit("93.184.215.15") == 1


def test_a_new_investigation_starts_over() -> None:
    gate = AddressGate()
    gate.allow(IP, 3)
    for _ in range(MIN_ATTEMPTS):
        gate.record(IP, dropped=True)
    gate.allow(IP, 3)
    gate.record(IP, dropped=True)
    assert gate.limit(IP) == 3


async def test_slowing_down_holds_back_those_already_waiting() -> None:
    gate = AddressGate()
    gate.allow(IP, 3)
    active: list[int] = []
    peaks: list[int] = []
    release = asyncio.Event()

    async def use(index: int) -> None:
        async with gate.slot(IP):
            active.append(index)
            peaks.append(len(active))
            if index < 3:
                await release.wait()
            await asyncio.sleep(0)
            active.remove(index)

    tasks = [asyncio.create_task(use(index)) for index in range(8)]
    await asyncio.sleep(0.01)
    assert len(active) == 3
    for _ in range(MIN_ATTEMPTS):
        gate.record(IP, dropped=True)
    release.set()
    async with asyncio.timeout(1):
        await asyncio.gather(*tasks)
    assert peaks == [1, 2, 3, 1, 1, 1, 1, 1]


async def test_a_cancelled_waiter_does_not_keep_a_slot() -> None:
    gate = AddressGate()
    held = await gate.acquire(IP)
    waiting = asyncio.create_task(gate.acquire(IP))
    await asyncio.sleep(0)
    waiting.cancel()
    await asyncio.gather(waiting, return_exceptions=True)
    held.release()
    async with asyncio.timeout(1), gate.slot(IP):
        pass


@pytest.mark.parametrize(
    ("failure", "scheme"),
    [("reset", "https"), ("cut", "https"), ("silent", "https"), ("reset", "http"), ("cut", "http")],
)
async def test_dropped_http_connections_slow_the_address_down(failure: str, scheme: str) -> None:
    """Through the real HTTP stack, whatever exception it wraps the drop in."""
    gate = AddressGate()
    gate.allow(IP, 3)
    async with flaky([failure]) as (port, _):
        transport = GuardedTransport(
            resolve=fake_resolve(IP),
            inner_factory=lambda: ToLocalServer(port, unverified_context(), []),
            gate=gate,
        )
        settings = Settings(http_timeout_s=0.1, http_rate_per_s=1000, http_burst=1000)
        client = InspectionClient(settings, gate, transport, connect_timeout_s=0.1)
        try:
            for index in range(MIN_ATTEMPTS):
                with pytest.raises(httpx.HTTPError):
                    await client.fetch(f"{scheme}://n{index}.example.com/", PortCache())
        finally:
            await client.aclose()
    assert gate.limit(IP) == 1


async def test_answered_requests_keep_the_speed() -> None:
    gate = AddressGate()
    gate.allow(IP, 3)
    transport = GuardedTransport(
        resolve=fake_resolve(IP),
        inner_factory=lambda: httpx.MockTransport(lambda request: httpx.Response(204)),
        gate=gate,
    )
    client = InspectionClient(Settings(http_rate_per_s=1000, http_burst=1000), gate, transport)
    try:
        for index in range(30):
            await client.fetch(f"http://n{index}.example.com/")
    finally:
        await client.aclose()
    assert gate.limit(IP) == 3
