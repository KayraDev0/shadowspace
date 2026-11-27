"""The port cache, checked against the real HTTP and socket stack wherever possible."""

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import anyio
import httpx
import pytest

from app.collectors.base import CollectorResult, InvestigationContext, run_collector
from app.collectors.http_collector import HttpCollector
from app.collectors.targets_collector import Host
from app.collectors.tls_collector import Handshake, HandshakeError, TlsCollector, tcp_handshake
from app.core.config import Settings
from app.core.gate import AddressGate
from app.core.http import GuardedTransport, InspectionClient, PortError, unverified_context
from app.core.ports import PortCache, PortState, PortUnavailableError, connect_failure
from app.models.enums import AssetType
from tests.conftest import ContextFactory
from tests.core.test_ssrf import ToLocalServer, fake_resolve

IP = "93.184.215.14"
OTHER_IP = "93.184.215.15"
NAMES = [f"{label}.example.com" for label in "abcde"]
FAST = Settings(http_rate_per_s=1000, http_burst=1000)


class Counting(ToLocalServer):
    """The real HTTP transport, pointed at a local port; counts what reaches it."""

    def __init__(self, port: int, sent: list[str]) -> None:
        super().__init__(port, unverified_context(), sent)


def inspector(port: int, sent: list[str], connect_timeout_s: float = 1.0) -> InspectionClient:
    gate = AddressGate()
    transport = GuardedTransport(
        resolve=fake_resolve(IP), inner_factory=lambda: Counting(port, sent), gate=gate
    )
    return InspectionClient(
        FAST, gate, transport, connect_timeout_s=connect_timeout_s, retry_delay_s=(0, 0)
    )


async def closed_port() -> int:
    server = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)
    port = int(server.sockets[0].getsockname()[1])
    server.close()
    await server.wait_closed()
    return port


@asynccontextmanager
async def server(reply: bytes | None) -> AsyncIterator[tuple[int, list[int]]]:
    """Accepts connections; answers with `reply`, or stays silent when it is None."""
    accepted: list[int] = []
    release = asyncio.Event()

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        accepted.append(1)
        if reply is None:
            await release.wait()
        else:
            await reader.read(100)
            writer.write(reply)
        writer.close()

    listening = await asyncio.start_server(handle, "127.0.0.1", 0)
    try:
        yield listening.sockets[0].getsockname()[1], accepted
    finally:
        release.set()
        listening.close()


async def attempts(client: InspectionClient, ports: PortCache, scheme: str) -> list[Exception]:
    errors: list[Exception] = []
    for name in NAMES:
        try:
            await client.fetch(f"{scheme}://{name}/", ports)
        except httpx.HTTPError as exc:
            errors.append(exc)
    return errors


async def test_refused_port_is_tried_once() -> None:
    sent: list[str] = []
    ports = PortCache()
    client = inspector(await closed_port(), sent)
    try:
        errors = await attempts(client, ports, "http")
    finally:
        await client.aclose()
    assert [type(e) for e in errors] == [PortError] * 5
    assert {e.state for e in errors if isinstance(e, PortError)} == {PortState.REFUSED}
    assert len(sent) == 1
    assert ports.get(IP, 80) is PortState.REFUSED
    # Only that port of that address.
    assert (ports.get(IP, 443), ports.get(OTHER_IP, 80)) == (None, None)


async def test_two_short_connect_timeouts_give_a_port_up(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def never_connects(*args: Any, **kwargs: Any) -> Any:
        await asyncio.Event().wait()

    monkeypatch.setattr(anyio, "connect_tcp", never_connects)
    sent: list[str] = []
    ports = PortCache()
    client = inspector(1, sent, connect_timeout_s=0.05)
    try:
        async with asyncio.timeout(2):
            errors = await attempts(client, ports, "https")
    finally:
        await client.aclose()
    assert [getattr(e, "state", None) for e in errors] == [PortState.NO_ANSWER] * 5
    assert len(sent) == 2


@pytest.mark.parametrize("state", list(PortState))
def test_a_port_that_connected_is_never_given_up(state: PortState) -> None:
    ports = PortCache()
    ports.mark_open(IP, 443)
    for _ in range(3):
        ports.mark(IP, 443, state)
    assert ports.get(IP, 443) is None


def test_a_later_connection_clears_an_earlier_failure() -> None:
    ports = PortCache()
    ports.mark(IP, 443, PortState.REFUSED)
    ports.mark_open(IP, 443)
    assert ports.get(IP, 443) is None


async def test_a_real_connection_marks_the_port_open() -> None:
    ports = PortCache()
    sent: list[str] = []
    async with server(b"HTTP/1.1 204 No Content\r\n\r\n") as (port, _):
        client = inspector(port, sent)
        try:
            await client.fetch("http://a.example.com/", ports)
        finally:
            await client.aclose()
    ports.mark(IP, 80, PortState.REFUSED)
    assert ports.get(IP, 80) is None


@pytest.mark.parametrize(
    ("reply", "scheme", "connections"),
    [
        # The TCP port is open; the TLS handshake of this name fails.
        (b"not tls at all\r\n\r\n", "https", 5),
        # A cut handshake is tried once more for each name.
        (b"", "https", 10),
        # The port is open; the HTTP answer is broken.
        (b"garbage\r\n\r\n", "http", 5),
        (b"", "http", 5),
    ],
)
async def test_failures_after_connecting_are_asked_for_every_name(
    reply: bytes, scheme: str, connections: int
) -> None:
    sent: list[str] = []
    ports = PortCache()
    async with server(reply) as (port, accepted):
        client = inspector(port, sent)
        try:
            errors = await attempts(client, ports, scheme)
        finally:
            await client.aclose()
    assert len(errors) == 5
    assert not any(isinstance(e, PortError) for e in errors)
    assert len(accepted) == connections
    assert (ports.get(IP, 80), ports.get(IP, 443)) == (None, None)


async def test_open_port_serves_every_name() -> None:
    sent: list[str] = []
    ports = PortCache()
    async with server(b"HTTP/1.1 204 No Content\r\n\r\n") as (port, accepted):
        client = inspector(port, sent)
        try:
            assert await attempts(client, ports, "http") == []
        finally:
            await client.aclose()
    assert len(accepted) == 5


async def test_read_timeout_is_separate_from_connect_timeout() -> None:
    ports = PortCache()
    sent: list[str] = []
    async with server(None) as (port, _):
        gate = AddressGate()
        transport = GuardedTransport(
            resolve=fake_resolve(IP), inner_factory=lambda: Counting(port, sent), gate=gate
        )
        settings = Settings(http_timeout_s=0.2, http_rate_per_s=1000)
        client = InspectionClient(settings, gate, transport, connect_timeout_s=5)
        try:
            with pytest.raises(httpx.ReadTimeout):
                await client.fetch("http://a.example.com/", ports)
        finally:
            await client.aclose()
    assert ports.get(IP, 80) is None


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (ConnectionRefusedError(), PortState.REFUSED),
        (TimeoutError(), PortState.NO_ANSWER),
        (OSError("network unreachable"), None),
        (ExceptionGroup("all failed", [ConnectionRefusedError()]), PortState.REFUSED),
    ],
)
def test_what_a_connect_error_says(error: Exception, expected: PortState | None) -> None:
    wrapped = OSError("All connection attempts failed")
    wrapped.__cause__ = error
    assert connect_failure(wrapped) is expected


async def test_tls_connect_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    async def never_connects(*args: Any, **kwargs: Any) -> Any:
        await asyncio.Event().wait()

    monkeypatch.setattr(asyncio, "open_connection", never_connects)
    with pytest.raises(PortUnavailableError) as caught:
        await tcp_handshake("127.0.0.1", 1, "a.example.com", connect_timeout_s=0.05)
    assert caught.value.state is PortState.NO_ANSWER


async def test_tls_refused_and_silent_handshake_differ() -> None:
    with pytest.raises(PortUnavailableError):
        await tcp_handshake("127.0.0.1", await closed_port(), "a.example.com")
    async with server(None) as (port, _):
        with pytest.raises(HandshakeError, match="timed out"):
            await tcp_handshake("127.0.0.1", port, "a.example.com", handshake_timeout_s=0.05)


def shared_hosts(ctx: InvestigationContext, addresses: dict[str, str]) -> None:
    hosts = tuple(Host(n, AssetType.SUBDOMAIN, (ip,)) for n, ip in addresses.items())
    ctx.results["targets"] = CollectorResult(artifacts={"hosts": hosts})


async def run_tls(
    make_context: ContextFactory, error: Exception, addresses: dict[str, str]
) -> tuple[list[str], dict[str, str], InvestigationContext]:
    tried: list[str] = []

    async def connect(address: str, server_name: str) -> Handshake:
        tried.append(server_name)
        raise error

    async def resolve(host: str, port: int) -> list[str]:
        return [addresses[host]]

    ctx = make_context(target_resolve=resolve)
    shared_hosts(ctx, addresses)
    run = await run_collector(TlsCollector(connect, rate_per_s=1000), ctx)
    assert run.result.errors == []
    return tried, {r["host"]: r["status"] for r in run.result.raw["hosts"]}, ctx


@pytest.mark.parametrize(
    ("state", "status"),
    [(PortState.REFUSED, "closed"), (PortState.NO_ANSWER, "unreachable")],
)
async def test_tls_tries_a_dead_port_once_per_address(
    state: PortState, status: str, make_context: ContextFactory
) -> None:
    addresses = {**dict.fromkeys(NAMES, IP), "z.example.com": OTHER_IP}
    tried, statuses, ctx = await run_tls(make_context, PortUnavailableError(state), addresses)
    # A refusal settles it at once, silence only the second time; plus the other address.
    assert len(tried) == (2 if state is PortState.REFUSED else 3)
    assert set(statuses.values()) == {status}
    assert len(statuses) == 6
    assert ctx.ports.get(IP, 443) is state


async def test_tls_handshake_failure_is_tried_for_every_name(
    make_context: ContextFactory,
) -> None:
    addresses = dict.fromkeys(NAMES, IP)
    tried, _, ctx = await run_tls(make_context, HandshakeError("unknown name"), addresses)
    assert sorted(tried) == NAMES
    assert ctx.ports.get(IP, 443) is None


async def test_http_skips_what_tls_found_dead_and_reports_it_calmly(
    make_context: ContextFactory,
) -> None:
    sent: list[str] = []
    client = inspector(await closed_port(), sent)
    ctx = make_context(inspect=client)
    for _ in range(2):
        ctx.ports.mark(IP, 443, PortState.NO_ANSWER)
    shared_hosts(ctx, dict.fromkeys(NAMES, IP))
    try:
        run = await run_collector(HttpCollector(), ctx)
    finally:
        await client.aclose()
    # One connection to port 80 for all five names, and none to port 443.
    assert len(sent) == 1
    assert run.result.errors == []
    assert run.result.warnings == ["http_ports_unavailable|count=5"]
    stops = {(r["http"]["stop"], r["https"]["stop"]) for r in run.result.raw["hosts"]}
    assert stops == {("port_closed", "no_answer")}
    assert all(r["ports_unavailable"] for r in run.result.raw["hosts"])
    assert run.result.assets[0].attributes["http"]["ports_unavailable"] is True


def test_each_investigation_starts_with_an_empty_cache(make_context: ContextFactory) -> None:
    first, second = make_context(), make_context()
    first.ports.mark(IP, 443, PortState.REFUSED)
    assert second.ports.get(IP, 443) is None
