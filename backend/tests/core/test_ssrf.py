import ssl
from collections.abc import Callable
from pathlib import Path

import httpx
import pytest

from app.core.config import Settings
from app.core.http import GuardedTransport, HttpClient, user_agent
from app.core.netguard import (
    BlockedAddressError,
    Resolve,
    connect_checked,
    is_public_ip,
    resolve_public_ips,
)
from tests.certs import issue, server_context, tls_server

PUBLIC = "93.184.215.14"
OTHER_PUBLIC = "93.184.215.15"


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.1.2.3",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "240.0.0.1",
        "::1",
        "::",
        "fe80::1%eth0",
        "fd00::1",
        "ff02::1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "64:ff9b::a00:1",
        "2002:7f00:1::",
        "not-an-ip",
    ],
)
def test_non_public_addresses(address: str) -> None:
    assert not is_public_ip(address)


@pytest.mark.parametrize("address", ["93.184.215.14", "2606:4700:4700::1111"])
def test_public_addresses(address: str) -> None:
    assert is_public_ip(address)


def fake_resolve(*addresses: str) -> Resolve:
    async def resolve(host: str, port: int) -> list[str]:
        return list(addresses)

    return resolve


async def test_any_private_address_blocks_the_whole_host() -> None:
    with pytest.raises(BlockedAddressError):
        await resolve_public_ips("example.com", 443, fake_resolve(PUBLIC, "10.0.0.1"))


async def test_connect_checked_only_hands_out_checked_addresses() -> None:
    connected: list[str] = []

    async def connect(address: str) -> None:
        connected.append(address)
        if address == PUBLIC:
            raise OSError("unreachable")

    resolve = fake_resolve(PUBLIC, OTHER_PUBLIC)
    await connect_checked("example.com", 443, connect, resolve=resolve)
    assert connected == [PUBLIC, OTHER_PUBLIC]


@pytest.mark.parametrize(("port", "address"), [(22, PUBLIC), (443, "127.0.0.1")])
async def test_connect_checked_never_connects_when_refused(port: int, address: str) -> None:
    async def connect(target: str) -> None:
        raise AssertionError(f"connected to {target}")

    with pytest.raises(BlockedAddressError):
        await connect_checked("example.com", port, connect, resolve=fake_resolve(address))


Handler = Callable[[httpx.Request], httpx.Response]


class Recorder:
    """Stands in for the network behind the guard; one instance per connection pool."""

    def __init__(self, handler: Handler | None = None) -> None:
        self.handler = handler or (lambda request: httpx.Response(200, text="ok"))
        self.requests: list[httpx.Request] = []
        self.pools: list[httpx.MockTransport] = []

    def pool(self) -> httpx.MockTransport:
        def handle(request: httpx.Request) -> httpx.Response:
            self.requests.append(request)
            return self.handler(request)

        transport = httpx.MockTransport(handle)
        self.pools.append(transport)
        return transport

    @property
    def addresses(self) -> list[str]:
        return [request.url.host for request in self.requests]


def guarded(recorder: Recorder, resolve: Resolve) -> HttpClient:
    transport = GuardedTransport(resolve=resolve, inner_factory=recorder.pool)
    return HttpClient(Settings(http_rate_per_s=1000, http_burst=1000), transport)


def redirect(location: str, status: int = 302) -> httpx.Response:
    return httpx.Response(status, headers={"Location": location})


async def test_request_is_pinned_and_keeps_the_host_name() -> None:
    recorder = Recorder()
    client = guarded(recorder, fake_resolve(PUBLIC))
    try:
        response = await client.get("https://www.example.com/path?q=1")
    finally:
        await client.aclose()
    sent = recorder.requests[0]
    assert str(sent.url) == f"https://{PUBLIC}/path?q=1"
    assert sent.headers["Host"] == "www.example.com"
    assert sent.headers["User-Agent"] == user_agent(Settings())
    assert sent.extensions["sni_hostname"] == "www.example.com"
    # Redirects and callers see the name, not the address.
    assert str(response.request.url) == "https://www.example.com/path?q=1"


async def test_host_header_cannot_be_overridden() -> None:
    recorder = Recorder()
    client = guarded(recorder, fake_resolve(PUBLIC))
    try:
        await client.get("https://example.com/", headers={"Host": "other.test"})
    finally:
        await client.aclose()
    assert recorder.requests[0].headers["Host"] == "example.com"


async def test_ipv6_addresses_can_be_pinned() -> None:
    recorder = Recorder()
    client = guarded(recorder, fake_resolve("2606:4700:4700::1111"))
    try:
        await client.get("https://example.com/")
    finally:
        await client.aclose()
    assert recorder.addresses == ["2606:4700:4700::1111"]
    assert recorder.requests[0].headers["Host"] == "example.com"


async def test_next_address_is_tried_when_one_does_not_connect() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == PUBLIC:
            raise httpx.ConnectError("unreachable", request=request)
        return httpx.Response(200)

    recorder = Recorder(handler)
    client = guarded(recorder, fake_resolve(PUBLIC, OTHER_PUBLIC))
    try:
        response = await client.get("http://example.com/")
    finally:
        await client.aclose()
    assert response.status_code == 200
    assert recorder.addresses == [PUBLIC, OTHER_PUBLIC]


@pytest.mark.parametrize("address", ["127.0.0.1", "169.254.169.254", "::1"])
async def test_client_blocks_private_destination_at_connect_time(address: str) -> None:
    recorder = Recorder()
    client = guarded(recorder, fake_resolve(address))
    try:
        with pytest.raises(BlockedAddressError):
            await client.get("http://rebind.example.com/")
    finally:
        await client.aclose()
    assert recorder.requests == []


async def test_unresolvable_host_is_a_connect_error() -> None:
    client = guarded(Recorder(), fake_resolve())
    try:
        with pytest.raises(httpx.ConnectError):
            await client.get("http://example.com/")
    finally:
        await client.aclose()


@pytest.mark.parametrize(
    "location",
    [
        "http://metadata.example.com/",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/",
        "http://example.com:22/",
        "https://example.com:8443/",
    ],
)
async def test_redirect_to_a_forbidden_destination_is_blocked(location: str) -> None:
    async def resolve(host: str, port: int) -> list[str]:
        if host.startswith("metadata"):
            return ["169.254.169.254"]
        return [PUBLIC] if host == "example.com" else [host]

    recorder = Recorder(lambda request: redirect(location))
    client = guarded(recorder, resolve)
    try:
        with pytest.raises(BlockedAddressError):
            await client.get("http://example.com/")
    finally:
        await client.aclose()
    assert recorder.addresses == [PUBLIC]


async def test_every_redirect_hop_is_resolved_again() -> None:
    answers = iter([[PUBLIC], ["10.0.0.1"]])

    async def rebinding(host: str, port: int) -> list[str]:
        return next(answers)

    recorder = Recorder(lambda request: redirect("/next"))
    client = guarded(recorder, rebinding)
    try:
        with pytest.raises(BlockedAddressError):
            await client.get("http://example.com/")
    finally:
        await client.aclose()
    assert recorder.addresses == [PUBLIC]


async def test_redirect_to_another_host_is_pinned_with_its_own_name() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.headers["Host"] == "example.com":
            return redirect("https://www.example.com/start", 301)
        if request.url.path == "/start":
            return redirect("/home")
        return httpx.Response(200, text="ok")

    async def resolve(host: str, port: int) -> list[str]:
        return [PUBLIC] if host == "example.com" else [OTHER_PUBLIC]

    recorder = Recorder(handler)
    client = guarded(recorder, resolve)
    try:
        response = await client.get("http://example.com/")
    finally:
        await client.aclose()
    assert str(response.request.url) == "https://www.example.com/home"
    sent = [
        (r.url.host, r.headers["Host"], r.extensions["sni_hostname"]) for r in recorder.requests
    ]
    assert sent == [
        (PUBLIC, "example.com", "example.com"),
        (OTHER_PUBLIC, "www.example.com", "www.example.com"),
        (OTHER_PUBLIC, "www.example.com", "www.example.com"),
    ]


async def test_names_sharing_an_address_never_share_a_pool() -> None:
    recorder = Recorder()
    client = guarded(recorder, fake_resolve(PUBLIC))
    try:
        for url in ("https://a.example.com/", "https://b.example.com/", "https://a.example.com/"):
            await client.get(url)
    finally:
        await client.aclose()
    assert len(recorder.pools) == 2


async def test_idle_pools_are_closed_but_busy_ones_are_kept() -> None:
    closed: list[int] = []

    class Body(httpx.AsyncByteStream):
        async def __aiter__(self):  # type: ignore[no-untyped-def]
            yield b"ok"

    class Inner(httpx.AsyncBaseTransport):
        def __init__(self, number: int) -> None:
            self.number = number

        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, stream=Body())

        async def aclose(self) -> None:
            closed.append(self.number)

    numbers = iter(range(10))
    transport = GuardedTransport(
        resolve=fake_resolve(PUBLIC), inner_factory=lambda: Inner(next(numbers)), max_pools=1
    )

    async def open_response(host: str) -> httpx.Response:
        return await transport.handle_async_request(httpx.Request("GET", f"https://{host}/"))

    busy = await open_response("a.example.com")
    second = await open_response("b.example.com")
    assert closed == []
    await busy.aclose()
    await second.aclose()
    await (await open_response("c.example.com")).aclose()
    assert closed == [0, 1]
    await transport.aclose()
    assert closed == [0, 1, 2]


class ToLocalServer(httpx.AsyncBaseTransport):
    """Sends the already pinned request to the local test server instead."""

    def __init__(self, port: int, context: ssl.SSLContext, pinned: list[str]) -> None:
        self._port = port
        self._pinned = pinned
        self._inner = httpx.AsyncHTTPTransport(verify=context, http2=True, trust_env=False)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self._pinned.append(request.url.host)
        request.url = request.url.copy_with(host="127.0.0.1", port=self._port)
        return await self._inner.handle_async_request(request)

    async def aclose(self) -> None:
        await self._inner.aclose()


@pytest.mark.parametrize(
    ("requested", "valid"), [("www.example.com", True), ("other.example.com", False)]
)
async def test_tls_uses_the_name_for_sni_and_verification(
    tmp_path: Path, requested: str, valid: bool
) -> None:
    authority = issue("Test CA", ca=True)
    leaf = issue("www.example.com", issuer=authority, sans=["www.example.com"])
    trust = ssl.create_default_context(cadata=authority.pem.decode())
    pinned: list[str] = []
    async with tls_server(server_context(tmp_path, leaf)) as server:
        transport = GuardedTransport(
            resolve=fake_resolve(PUBLIC),
            inner_factory=lambda: ToLocalServer(server.port, trust, pinned),
        )
        client = HttpClient(Settings(), transport)
        try:
            if valid:
                response = await client.get(f"https://{requested}/")
                assert response.text == "ok"
                assert server.hosts == [requested]
            else:
                with pytest.raises(httpx.ConnectError, match="CERTIFICATE_VERIFY_FAILED"):
                    await client.get(f"https://{requested}/")
        finally:
            await client.aclose()
    assert server.server_names == [requested]
    assert pinned == [PUBLIC]


async def test_default_client_uses_the_guarded_transport() -> None:
    client = HttpClient(Settings())
    try:
        assert isinstance(client._client._transport, GuardedTransport)
    finally:
        await client.aclose()
