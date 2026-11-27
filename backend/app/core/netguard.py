"""SSRF guard: resolve a host and refuse any non-public address.

Callers must connect to the returned IP rather than resolving the name again,
otherwise DNS rebinding could swap in a private address after the check.
"""

import asyncio
import ipaddress
import socket
from collections.abc import Awaitable, Callable

Resolve = Callable[[str, int], Awaitable[list[str]]]

# The only ports ShadowSpace connects to on behalf of a target-influenced name.
ALLOWED_PORTS = frozenset({80, 443})

_NAT64 = ipaddress.ip_network("64:ff9b::/96")


class BlockedAddressError(Exception):
    pass


def is_public_ip(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        embedded = ip.ipv4_mapped or ip.sixtofour
        if ip.teredo:
            embedded = ip.teredo[1]
        if ip in _NAT64:
            embedded = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        if embedded is not None:
            return is_public_ip(str(embedded))
    return ip.is_global and not (ip.is_multicast or ip.is_reserved or ip.is_unspecified)


async def system_resolve(host: str, port: int) -> list[str]:
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return list(dict.fromkeys(str(info[4][0]) for info in infos))


async def resolve_public_ips(host: str, port: int, resolve: Resolve = system_resolve) -> list[str]:
    """All addresses of `host`; raises if resolution fails or ANY address is non-public."""
    try:
        addresses = await resolve(host, port)
    except OSError as exc:
        raise ConnectionError(f"could not resolve {host}") from exc
    if not addresses:
        raise ConnectionError(f"could not resolve {host}")
    if not all(is_public_ip(address) for address in addresses):
        raise BlockedAddressError(f"{host} resolves to a non-public address")
    return addresses


async def connect_checked[T](
    host: str,
    port: int,
    connect: Callable[[str], Awaitable[T]],
    *,
    resolve: Resolve = system_resolve,
    retry_on: tuple[type[Exception], ...] = (OSError,),
) -> T:
    """Check `host` now and call `connect` with a checked address, never with the name.

    The next address is tried when `connect` raises one of `retry_on`.
    """
    if port not in ALLOWED_PORTS:
        raise BlockedAddressError(f"port {port} is not allowed")
    addresses = await resolve_public_ips(host, port, resolve)
    for address in addresses[:-1]:
        try:
            return await connect(address)
        except retry_on:
            continue
    return await connect(addresses[-1])
