import asyncio
import ssl
from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest
from pydantic import ValidationError

from app import __version__
from app.core.config import Settings
from app.core.gate import AddressGate
from app.core.http import (
    GuardedTransport,
    HttpClient,
    InspectionClient,
    unverified_context,
    user_agent,
)
from app.core.netguard import BlockedAddressError
from app.core.tiers import PassiveViolationError, passive_scope
from tests.certs import issue, server_context, tls_server
from tests.core.test_ssrf import PUBLIC, Recorder, ToLocalServer, fake_resolve

FAST = Settings(http_rate_per_s=1000, http_burst=1000)


def inspector(
    recorder: Recorder, address: str = PUBLIC, settings: Settings = FAST
) -> InspectionClient:
    gate = AddressGate()
    transport = GuardedTransport(
        resolve=fake_resolve(address), inner_factory=recorder.pool, gate=gate
    )
    return InspectionClient(settings, gate, transport)


def test_user_agent_names_the_project() -> None:
    assert user_agent(Settings()) == (
        f"ShadowSpace/{__version__} (+https://github.com/KayraDev0/shadowspace)"
    )


@pytest.mark.parametrize("url", ["http://x.test", "https://x.test/\r\nX: y", "https://ü.test"])
def test_project_url_must_be_safe_for_a_header(url: str) -> None:
    with pytest.raises(ValidationError):
        Settings(project_url=url)


async def test_never_stores_cookies_or_sends_credentials() -> None:
    recorder = Recorder(
        lambda request: httpx.Response(200, headers={"Set-Cookie": "session=secret; Path=/"})
    )
    client = inspector(recorder)
    try:
        await client.fetch("https://user:password@example.com/a#fragment")
        page = await client.fetch("https://example.com/b")
    finally:
        await client.aclose()
    for sent in recorder.requests:
        assert "authorization" not in sent.headers
        assert "cookie" not in sent.headers
        assert sent.headers["User-Agent"] == user_agent(FAST)
        assert sent.headers["Accept-Encoding"] == "identity"
    assert page.headers["Set-Cookie"].startswith("session=")


async def test_redirects_are_returned_not_followed() -> None:
    recorder = Recorder(
        lambda request: httpx.Response(302, headers={"Location": "https://other.test/"})
    )
    client = inspector(recorder)
    try:
        page = await client.fetch("http://example.com/")
    finally:
        await client.aclose()
    assert (page.status, page.headers["Location"]) == (302, "https://other.test/")
    assert len(recorder.requests) == 1


@pytest.mark.parametrize("address", ["127.0.0.1", "10.0.0.1", "169.254.169.254"])
async def test_address_check_applies(address: str) -> None:
    recorder = Recorder()
    client = inspector(recorder, address)
    try:
        with pytest.raises(BlockedAddressError):
            await client.fetch("https://example.com/")
    finally:
        await client.aclose()
    assert recorder.requests == []


async def test_passive_scope_blocks_inspection() -> None:
    client = inspector(Recorder())
    try:
        with passive_scope("example.com"), pytest.raises(PassiveViolationError):
            await client.fetch("https://www.example.com/")
    finally:
        await client.aclose()


async def test_large_body_is_cut_not_rejected() -> None:
    recorder = Recorder(lambda request: httpx.Response(200, content=b"x" * 5000))
    client = inspector(recorder, settings=Settings(http_max_response_bytes=1000))
    try:
        page = await client.fetch("https://example.com/")
    finally:
        await client.aclose()
    assert (len(page.body), page.truncated) == (1000, True)


async def test_trickling_body_is_cut_by_the_time_limit() -> None:
    class Trickle(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            yield b"start"
            await asyncio.Event().wait()

    recorder = Recorder(lambda request: httpx.Response(200, stream=Trickle()))
    client = inspector(recorder, settings=Settings(http_timeout_s=0.05))
    try:
        page = await client.fetch("https://example.com/")
    finally:
        await client.aclose()
    assert (page.body, page.truncated) == (b"start", True)


class Counting(httpx.AsyncBaseTransport):
    """Tracks how many requests are being answered per address at once."""

    def __init__(self, active: dict[str, int], peaks: dict[str, int]) -> None:
        self.active, self.peaks = active, peaks

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        address = request.url.host
        self.active[address] = self.active.get(address, 0) + 1
        self.peaks[address] = max(self.peaks.get(address, 0), self.active[address])
        self.peaks["total"] = max(self.peaks.get("total", 0), sum(self.active.values()))
        for _ in range(5):
            await asyncio.sleep(0)

        class Body(httpx.AsyncByteStream):
            async def __aiter__(inner) -> AsyncIterator[bytes]:
                await asyncio.sleep(0)
                yield b"ok"

            async def aclose(inner) -> None:
                self.active[address] -= 1

        return httpx.Response(200, stream=Body())


async def test_one_request_per_address_and_others_in_parallel() -> None:
    active: dict[str, int] = {}
    peaks: dict[str, int] = {}

    async def resolve(host: str, port: int) -> list[str]:
        return ["93.184.215.20" if host.startswith("other") else PUBLIC]

    gate = AddressGate()
    transport = GuardedTransport(
        resolve=resolve, inner_factory=lambda: Counting(active, peaks), gate=gate
    )
    client = InspectionClient(FAST, gate, transport)
    names = ["a", "b", "c", "other1"]
    try:
        async with asyncio.timeout(2):
            await asyncio.gather(*(client.fetch(f"https://{n}.example.com/") for n in names))
    finally:
        await client.aclose()
    assert peaks == {PUBLIC: 1, "93.184.215.20": 1, "total": 2}


async def test_gate_is_released_when_a_request_fails() -> None:
    def fail(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadError("reset", request=request)

    client = inspector(Recorder(fail))
    try:
        async with asyncio.timeout(2):
            for _ in range(2):
                with pytest.raises(httpx.ReadError):
                    await client.fetch("https://example.com/")
    finally:
        await client.aclose()


async def test_inspection_accepts_a_broken_certificate(tmp_path: Path) -> None:
    leaf = issue("elsewhere.test", sans=["elsewhere.test"])
    pinned: list[str] = []
    async with tls_server(server_context(tmp_path, leaf)) as server:
        gate = AddressGate()
        transport = GuardedTransport(
            resolve=fake_resolve(PUBLIC),
            inner_factory=lambda: ToLocalServer(server.port, unverified_context(), pinned),
            gate=gate,
        )
        client = InspectionClient(FAST, gate, transport)
        try:
            page = await client.fetch("https://www.example.com/")
        finally:
            await client.aclose()
    assert page.body == b"ok"
    assert server.server_names == ["www.example.com"]


async def test_real_clients_keep_verification_apart() -> None:
    """Third-party sources are verified; only the inspection client is not."""
    third_party = HttpClient(Settings())
    inspection = InspectionClient(Settings(), AddressGate())
    try:
        verified = third_party._client._transport
        unverified = inspection._transport
        assert isinstance(verified, GuardedTransport)
        assert isinstance(unverified, GuardedTransport)
        assert verified._ssl_context.verify_mode is ssl.CERT_REQUIRED
        assert verified._ssl_context.check_hostname
        assert unverified._ssl_context.verify_mode is ssl.CERT_NONE
        assert verified._ssl_context is not unverified._ssl_context
    finally:
        await third_party.aclose()
        await inspection.aclose()
