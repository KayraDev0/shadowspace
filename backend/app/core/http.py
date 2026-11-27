"""The only way to make outbound HTTP requests.

`HttpClient` talks to third-party sources and verifies certificates. `InspectionClient`
only looks at the investigated site and deliberately does not.
"""

import asyncio
import random
import ssl
from collections import OrderedDict
from collections.abc import AsyncIterator, Callable, Mapping
from dataclasses import dataclass

import httpx

from app import __version__
from app.core.classic_tls import CLASSIC_GROUP
from app.core.config import Settings
from app.core.gate import AddressGate
from app.core.netguard import (
    ALLOWED_PORTS,
    BlockedAddressError,
    Resolve,
    connect_checked,
    system_resolve,
)
from app.core.ports import (
    CONNECT_TIMEOUT_S,
    PortCache,
    PortState,
    PortUnavailableError,
    connect_failure,
    was_dropped,
    was_reset,
)
from app.core.ratelimit import HostRateLimiter
from app.core.tiers import ensure_host_allowed


def user_agent(settings: Settings) -> str:
    return f"ShadowSpace/{__version__} (+{settings.project_url})"


_MAX_REDIRECTS = 5
_DEFAULT_PORTS = {"http": 80, "https": 443}
# Idle pools beyond this are closed, oldest first.
_MAX_POOLS = 64
_RETRY_DELAY_S = (1.0, 2.0)


class ResponseTooLargeError(httpx.HTTPError):
    pass


class PortError(httpx.ConnectError):
    """The TCP port was refused or did not answer, now or for an earlier request."""

    def __init__(self, state: PortState, request: httpx.Request | None = None) -> None:
        super().__init__(str(PortUnavailableError(state)), request=request)
        self.state = state


InnerTransportFactory = Callable[[], httpx.AsyncBaseTransport]


@dataclass
class _Pool:
    transport: httpx.AsyncBaseTransport
    active: int = 0

    def release(self) -> None:
        self.active -= 1


class _ClosingStream(httpx.AsyncByteStream):
    """Calls `on_close` once, when the response body is closed."""

    def __init__(self, stream: httpx.AsyncByteStream, on_close: Callable[[], None]) -> None:
        self._stream = stream
        self._on_close = on_close
        self._released = False

    async def __aiter__(self) -> AsyncIterator[bytes]:
        async for chunk in self._stream:
            yield chunk

    async def aclose(self) -> None:
        if not self._released:
            self._released = True
            try:
                await self._stream.aclose()
            finally:
                self._on_close()


class GuardedTransport(httpx.AsyncBaseTransport):
    """Checks the destination for every request and connects to a checked IP.

    The request is rewritten to the address; the `Host` header, TLS SNI and certificate
    verification keep the original name.

    Connection pools are keyed by that name: pools are otherwise keyed by address, and
    two names on one address must never share a TLS connection verified for only one.
    """

    def __init__(
        self,
        *,
        resolve: Resolve = system_resolve,
        ssl_context: ssl.SSLContext | None = None,
        inner_factory: InnerTransportFactory | None = None,
        max_pools: int = _MAX_POOLS,
        gate: AddressGate | None = None,
    ) -> None:
        """With a `gate`, an address serves only as many requests at a time as the gate
        allows (one by default), until their responses are closed.

        A request carrying a `PortCache` in its `port_cache` extension is not sent to an
        address and port that already failed to connect, and records new failures there.
        """
        self._gate = gate
        self._resolve = resolve
        self._ssl_context = ssl_context or ssl.create_default_context()
        self._inner_factory = inner_factory or self._new_inner
        self._max_pools = max_pools
        self._pools: OrderedDict[tuple[str, str, int], _Pool] = OrderedDict()

    def _new_inner(self) -> httpx.AsyncBaseTransport:
        return httpx.AsyncHTTPTransport(
            verify=self._ssl_context,
            http2=True,
            # Environment proxies would bypass the address check.
            trust_env=False,
            limits=httpx.Limits(
                max_connections=10, max_keepalive_connections=2, keepalive_expiry=30.0
            ),
        )

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        url = request.url
        if url.scheme not in _DEFAULT_PORTS:
            raise BlockedAddressError(f"scheme {url.scheme} is not allowed")
        host = url.raw_host.decode("ascii").rstrip(".")
        port = url.port or _DEFAULT_PORTS[url.scheme]
        if port not in ALLOWED_PORTS:
            raise BlockedAddressError(f"port {port} is not allowed")

        async def send(address: str) -> httpx.Response:
            headers = httpx.Headers(request.headers)
            headers["Host"] = url.netloc.decode("ascii")
            pinned = httpx.Request(
                request.method,
                url.copy_with(host=address),
                headers=headers,
                stream=request.stream,
                extensions={**request.extensions, "sni_hostname": host},
            )
            key = (url.scheme, host, port)
            if self._gate is None:
                return await self._send_checking_port(key, address, pinned)
            lock = await self._gate.acquire(address)
            try:
                response = await self._send_checking_port(key, address, pinned)
            except BaseException:
                lock.release()
                raise
            assert isinstance(response.stream, httpx.AsyncByteStream)
            response.stream = _ClosingStream(response.stream, lock.release)
            return response

        try:
            return await connect_checked(
                host,
                port,
                send,
                resolve=self._resolve,
                retry_on=(httpx.ConnectError, httpx.ConnectTimeout),
            )
        except ConnectionError as exc:
            raise httpx.ConnectError(str(exc), request=request) from exc

    async def _send_checking_port(
        self, key: tuple[str, str, int], address: str, request: httpx.Request
    ) -> httpx.Response:
        ports: PortCache | None = request.extensions.get("port_cache")
        if ports is None:
            return await self._send_recorded(key, address, request)
        port = key[2]
        # Checked while holding the gate, so names waiting for one address see the result.
        if known := ports.get(address, port):
            raise PortError(known, request)
        failures: list[PortState] = []

        async def trace(event: str, info: Mapping[str, object]) -> None:
            # TLS has separate events: its failures may concern this name only.
            if event == "connection.connect_tcp.complete":
                ports.mark_open(address, port)
            error = info.get("exception")
            if event != "connection.connect_tcp.failed" or not isinstance(error, BaseException):
                return
            if state := connect_failure(error):
                failures.append(state)

        request.extensions = {**request.extensions, "trace": trace}
        try:
            return await self._send_recorded(key, address, request)
        except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
            if not failures:
                raise
            ports.mark(address, port, failures[0])
            raise PortError(failures[0], request) from exc

    async def _send_recorded(
        self, key: tuple[str, str, int], address: str, request: httpx.Request
    ) -> httpx.Response:
        """Tells the gate how the address copes with the connections it gets."""
        try:
            response = await self._send(key, request)
        except Exception as exc:
            if self._gate is not None and was_dropped(exc):
                self._gate.record(address, dropped=True)
            raise
        if self._gate is not None:
            self._gate.record(address, dropped=False)
        return response

    async def _send(self, key: tuple[str, str, int], request: httpx.Request) -> httpx.Response:
        pool = self._pools.get(key)
        if pool is None:
            pool = self._pools[key] = _Pool(self._inner_factory())
        self._pools.move_to_end(key)
        pool.active += 1
        try:
            await self._evict()
            response = await pool.transport.handle_async_request(request)
        except BaseException:
            pool.active -= 1
            raise
        assert isinstance(response.stream, httpx.AsyncByteStream)
        response.stream = _ClosingStream(response.stream, pool.release)
        return response

    async def _evict(self) -> None:
        excess = len(self._pools) - self._max_pools
        idle = [key for key, pool in self._pools.items() if not pool.active]
        for key in idle[: max(excess, 0)]:
            await self._pools.pop(key).transport.aclose()

    async def aclose(self) -> None:
        pools, self._pools = list(self._pools.values()), OrderedDict()
        for pool in pools:
            await pool.transport.aclose()


class HttpClient:
    """Shared client: HTTP/2, pooling, timeout, per-host rate limit, size cap, SSRF guard."""

    def __init__(
        self, settings: Settings, transport: httpx.AsyncBaseTransport | None = None
    ) -> None:
        """`transport` replaces the guarded transport and is meant for tests only."""
        self._limiter = HostRateLimiter(settings.http_rate_per_s, settings.http_burst)
        self._max_bytes = settings.http_max_response_bytes
        self._client = httpx.AsyncClient(
            transport=transport or GuardedTransport(),
            timeout=httpx.Timeout(settings.http_timeout_s),
            headers={"User-Agent": user_agent(settings)},
            max_redirects=_MAX_REDIRECTS,
            # Environment proxies would bypass the guarded transport.
            trust_env=False,
            event_hooks={"request": [self._before_request]},
        )

    async def _before_request(self, request: httpx.Request) -> None:
        # Runs for every redirect hop as well.
        ensure_host_allowed(request.url.host)
        await self._limiter.acquire(request.url.host)

    async def get(
        self,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        follow_redirects: bool = True,
        timeout_s: float | None = None,
        max_bytes: int | None = None,
    ) -> httpx.Response:
        """`timeout_s` and `max_bytes` override the defaults for slow or large sources."""
        limit = self._max_bytes if max_bytes is None else max_bytes
        async with self._client.stream(
            "GET",
            url,
            headers=headers,
            follow_redirects=follow_redirects,
            timeout=httpx.USE_CLIENT_DEFAULT if timeout_s is None else httpx.Timeout(timeout_s),
        ) as response:
            body = bytearray()
            async for chunk in response.aiter_bytes():
                body.extend(chunk)
                if len(body) > limit:
                    raise ResponseTooLargeError("response exceeds size limit")
        # The body is already decoded, so drop headers that describe the wire format.
        kept = [
            (key, value)
            for key, value in response.headers.multi_items()
            if key.lower() not in {"content-encoding", "content-length", "transfer-encoding"}
        ]
        return httpx.Response(
            response.status_code, headers=kept, content=bytes(body), request=response.request
        )

    async def aclose(self) -> None:
        await self._client.aclose()


@dataclass(frozen=True)
class Page:
    url: str
    status: int
    headers: httpx.Headers
    body: bytes
    # The body was cut at the size or time limit.
    truncated: bool = False
    # Set when this host's reset connection was retried with the smaller ClientHello.
    classic_retry: bool = False
    protocol: str | None = None
    cipher: str | None = None


def unverified_context(*, classic: bool = False) -> ssl.SSLContext:
    """For looking at a site only: broken certificates are findings, not a reason to stop."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    if classic:
        context.set_ecdh_curve(CLASSIC_GROUP)
    return context


def _negotiated(response: httpx.Response) -> tuple[str | None, str | None]:
    """TLS version and cipher. Python 3.12 cannot say which group was agreed on."""
    stream = response.extensions.get("network_stream")
    ssl_object = None if stream is None else stream.get_extra_info("ssl_object")
    if ssl_object is None:
        return None, None
    cipher = ssl_object.cipher()
    return ssl_object.version(), cipher[0] if cipher else None


class InspectionClient:
    """Single GET requests to the investigated site.

    It calls the transport directly, so there is no cookie jar, no authentication (not
    even from a URL), no netrc, no proxy and no automatic redirect: the caller decides
    which redirect is in scope. Certificates are NOT verified, so nothing secret may
    ever be sent through it.
    """

    def __init__(
        self,
        settings: Settings,
        gate: AddressGate,
        transport: httpx.AsyncBaseTransport | None = None,
        connect_timeout_s: float = CONNECT_TIMEOUT_S,
        classic_transport: httpx.AsyncBaseTransport | None = None,
        retry_delay_s: tuple[float, float] = _RETRY_DELAY_S,
    ) -> None:
        """The transports replace the guarded ones and are meant for tests only; a given
        `transport` also serves for the retry unless `classic_transport` is given."""
        self._connect_timeout_s = connect_timeout_s
        self._retry_delay_s = retry_delay_s
        self._transport = transport or GuardedTransport(ssl_context=unverified_context(), gate=gate)
        # Its own pools: connections made with the two offers are never mixed.
        self._classic = (
            classic_transport
            or transport
            or GuardedTransport(ssl_context=unverified_context(classic=True), gate=gate)
        )
        self._limiter = HostRateLimiter(settings.http_rate_per_s, settings.http_burst)
        self._timeout_s = settings.http_timeout_s
        self._max_bytes = settings.http_max_response_bytes
        self._headers = {
            "User-Agent": user_agent(settings),
            "Accept": "text/html,text/plain;q=0.9,*/*;q=0.5",
            # A compressed body could expand far past the size limit.
            "Accept-Encoding": "identity",
        }

    async def fetch(self, url: str, ports: PortCache | None = None) -> Page:
        """The body is cut at HTTP_MAX_RESPONSE_BYTES instead of raising.

        With `ports`, raises `PortError` for a port that cannot be connected to.
        """
        target = httpx.URL(url).copy_with(username=None, password=None, fragment=None)
        ensure_host_allowed(target.host)
        await self._limiter.acquire(target.host)
        timeout = httpx.Timeout(self._timeout_s, connect=self._connect_timeout_s)
        extensions: dict[str, object] = {"timeout": timeout.as_dict()}
        if ports is not None:
            extensions["port_cache"] = ports
        request = httpx.Request("GET", target, headers=self._headers, extensions=extensions)
        response, classic = await self._send(request, ports)
        protocol, cipher = _negotiated(response)
        body = bytearray()
        truncated = False
        try:
            # The per-read timeout does not stop a server that trickles bytes forever.
            async with asyncio.timeout(self._timeout_s):
                async for chunk in response.aiter_bytes():
                    body.extend(chunk)
                    if len(body) > self._max_bytes:
                        truncated = True
                        break
        except (TimeoutError, httpx.ReadTimeout):
            truncated = True
        finally:
            await response.aclose()
        return Page(
            str(target),
            response.status_code,
            response.headers,
            bytes(body[: self._max_bytes]),
            truncated,
            classic,
            protocol,
            cipher,
        )

    async def _send(
        self, request: httpx.Request, ports: PortCache | None
    ) -> tuple[httpx.Response, bool]:
        """An HTTPS connection reset before it was established is tried once more per host
        and investigation, with the smaller ClientHello. Nothing was sent yet, so no
        request is repeated."""
        host = request.url.host
        retried = ports is not None and host in ports.classic_hosts
        if retried:
            return await self._classic.handle_async_request(request), True
        # The transport may add to the extensions of a request it has sent.
        extensions = dict(request.extensions)
        try:
            return await self._transport.handle_async_request(request), False
        except PortError:
            # The TCP connection failed: no ClientHello was involved.
            raise
        except httpx.ConnectError as exc:
            if request.url.scheme != "https" or not was_reset(exc):
                raise
        if ports is not None:
            ports.classic_hosts.add(host)
        # The address gate is free while waiting.
        await asyncio.sleep(random.uniform(*self._retry_delay_s))
        await self._limiter.acquire(host)
        again = httpx.Request("GET", request.url, headers=self._headers, extensions=extensions)
        return await self._classic.handle_async_request(again), True

    async def aclose(self) -> None:
        await self._transport.aclose()
        if self._classic is not self._transport:
            await self._classic.aclose()
