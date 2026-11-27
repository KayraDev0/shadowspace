"""Minimal WHOIS (RFC 3912) client with IANA referral."""

import asyncio
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from app.core.netguard import Resolve, resolve_public_ips, system_resolve
from app.core.ratelimit import HostRateLimiter
from app.core.tiers import ensure_host_allowed

IANA_SERVER = "whois.iana.org"
WHOIS_PORT = 43
_MAX_BYTES = 256_000
_HOSTNAME = re.compile(r"^(?=.{4,253}$)([a-z0-9-]{1,63}\.)+[a-z][a-z0-9-]{1,62}$")
_REFERRAL = re.compile(r"^(?:refer|whois):[ \t]*(\S+)[ \t]*$", re.IGNORECASE | re.MULTILINE)

Connect = Callable[[str, int], Awaitable[tuple[asyncio.StreamReader, asyncio.StreamWriter]]]


class WhoisError(Exception):
    pass


@dataclass(frozen=True)
class WhoisResponse:
    server: str
    text: str


class WhoisClient:
    def __init__(
        self,
        *,
        timeout_s: float = 5.0,
        rate_per_s: float = 1.0,
        burst: int = 4,
        resolve: Resolve = system_resolve,
        connect: Connect = asyncio.open_connection,
    ) -> None:
        self._timeout_s = timeout_s
        self._limiter = HostRateLimiter(rate_per_s, burst)
        self._resolve = resolve
        self._connect = connect

    async def lookup(self, domain: str) -> WhoisResponse:
        """Ask IANA which server serves the TLD, then ask that server about `domain`."""
        tld = domain.rsplit(".", 1)[-1]
        iana = await self.query(IANA_SERVER, tld)
        match = _REFERRAL.search(iana)
        if match is None:
            raise WhoisError(f"no WHOIS server is published for .{tld}")
        server = match.group(1).lower().rstrip(".")
        if not _HOSTNAME.match(server):
            raise WhoisError("IANA returned an invalid WHOIS server name")
        return WhoisResponse(server, await self.query(server, domain))

    async def query(self, server: str, query: str) -> str:
        if not query.isascii() or not query.isprintable():
            raise WhoisError("invalid WHOIS query")
        ensure_host_allowed(server)
        await self._limiter.acquire(server)
        try:
            async with asyncio.timeout(self._timeout_s):
                return await self._exchange(server, query)
        except TimeoutError as exc:
            raise WhoisError(f"{server} timed out") from exc
        except OSError as exc:
            raise WhoisError(f"{server} is unreachable") from exc

    async def _exchange(self, server: str, query: str) -> str:
        addresses = await resolve_public_ips(server, WHOIS_PORT, self._resolve)
        reader, writer = await self._connect(addresses[0], WHOIS_PORT)
        try:
            writer.write(f"{query}\r\n".encode("ascii"))
            await writer.drain()
            data = bytearray()
            while chunk := await reader.read(4096):
                data.extend(chunk)
                if len(data) > _MAX_BYTES:
                    raise WhoisError(f"{server} response is too large")
        finally:
            writer.close()
        return data.decode("utf-8", errors="replace").replace("\x00", "")
