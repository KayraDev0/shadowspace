import asyncio
from typing import Any

import pytest

from app.core.netguard import BlockedAddressError
from app.core.whois import WhoisClient, WhoisError
from tests.fakes import FakeWriter


async def public(host: str, port: int) -> list[str]:
    return ["93.184.215.14"]


def client(reply: bytes | None, **kwargs: Any) -> tuple[WhoisClient, list[str]]:
    """`reply=None` simulates a server that never answers."""
    connected: list[str] = []

    async def connect(address: str, port: int) -> Any:
        connected.append(address)
        reader = asyncio.StreamReader()
        if reply is not None:
            reader.feed_data(reply)
            reader.feed_eof()
        return reader, FakeWriter(lambda data: None)

    kwargs.setdefault("resolve", public)
    return WhoisClient(connect=connect, **kwargs), connected


async def test_response_is_decoded_leniently() -> None:
    whois, _ = client(b"Registrar: Ex\xff\x00ample\n")
    assert await whois.query("whois.registry.test", "example.com") == "Registrar: Ex�ample\n"


async def test_silent_server_times_out() -> None:
    whois, _ = client(None, timeout_s=0.05)
    with pytest.raises(WhoisError, match="timed out"):
        await whois.query("whois.registry.test", "example.com")


async def test_oversized_response_is_refused() -> None:
    whois, _ = client(b"x" * 300_000)
    with pytest.raises(WhoisError, match="too large"):
        await whois.query("whois.registry.test", "example.com")


@pytest.mark.parametrize("address", ["127.0.0.1", "10.0.0.8", "::1"])
async def test_server_on_a_private_address_is_blocked(address: str) -> None:
    async def private(host: str, port: int) -> list[str]:
        return [address]

    whois, connected = client(b"", resolve=private)
    with pytest.raises(BlockedAddressError):
        await whois.query("whois.registry.test", "example.com")
    assert connected == []


async def test_query_cannot_smuggle_extra_lines() -> None:
    whois, connected = client(b"")
    with pytest.raises(WhoisError, match="invalid"):
        await whois.query("whois.registry.test", "example.com\r\nsecond")
    assert connected == []


async def test_tld_without_a_whois_server() -> None:
    whois, _ = client(b"domain: EXAMPLE\n")
    with pytest.raises(WhoisError, match="no WHOIS server"):
        await whois.lookup("example.com")
