"""Offline stand-ins for DNS and WHOIS."""

import asyncio
import json
from pathlib import Path
from typing import Any

import dns.exception
import dns.resolver
import dns.rrset

from app.core.whois import WhoisClient

FIXTURES = Path(__file__).parent / "fixtures"
Zone = dict[str, dict[str, list[str] | str]]


def fixture_text(path: str) -> str:
    return (FIXTURES / path).read_text(encoding="utf-8")


def load_zone(name: str = "example.com") -> Zone:
    zone: Zone = json.loads(fixture_text(f"dns/{name}.json"))
    return zone


class FakeAnswer:
    def __init__(self, rrset: dns.rrset.RRset) -> None:
        self.rrset = rrset

    def __iter__(self) -> Any:
        return iter(self.rrset)


class FakeResolver:
    """Serves a zone dict. The value "TIMEOUT" (per name/type or "*") times out."""

    def __init__(self, zone: Zone) -> None:
        self.zone = zone
        self.queries: list[tuple[str, str]] = []

    async def resolve(self, qname: str, rdtype: str) -> FakeAnswer:
        self.queries.append((qname, rdtype))
        if "*" in self.zone:
            raise dns.exception.Timeout()
        node = self.zone.get(qname)
        if node is None:
            raise dns.resolver.NXDOMAIN()
        records = node.get(rdtype)
        if records == "TIMEOUT":
            raise dns.exception.Timeout()
        if not records:
            raise dns.resolver.NoAnswer()
        assert isinstance(records, list)
        if rdtype == "TXT":
            records = [_quote_txt(record) for record in records]
        return FakeAnswer(dns.rrset.from_text_list(f"{qname}.", 300, "IN", rdtype, records))


def _quote_txt(value: str) -> str:
    chunks = [value[i : i + 255] for i in range(0, len(value), 255)] or [""]
    return " ".join('"' + c.replace("\\", "\\\\").replace('"', '\\"') + '"' for c in chunks)


class FakeWriter:
    def __init__(self, on_write: Any) -> None:
        self._on_write = on_write

    def write(self, data: bytes) -> None:
        self._on_write(data)

    async def drain(self) -> None: ...

    def close(self) -> None: ...


class FakeWhois:
    """`responses` maps (server, query) to text. Unknown servers are unreachable."""

    def __init__(self, responses: dict[tuple[str, str], str] | None = None) -> None:
        self.responses = responses or {}
        self.queries: list[tuple[str, str]] = []
        self._hosts: dict[str, str] = {}
        self.client = WhoisClient(
            resolve=self._resolve, connect=self._connect, rate_per_s=1000, burst=1000
        )

    async def _resolve(self, host: str, port: int) -> list[str]:
        address = f"93.184.0.{len(self._hosts) + 1}"
        self._hosts[address] = host
        return [address]

    async def _connect(self, address: str, port: int) -> Any:
        server = self._hosts[address]
        if not any(known == server for known, _ in self.responses):
            raise ConnectionRefusedError
        reader = asyncio.StreamReader()

        def answer(data: bytes) -> None:
            query = data.decode().strip()
            self.queries.append((server, query))
            reader.feed_data(self.responses.get((server, query), "").encode())
            reader.feed_eof()

        return reader, FakeWriter(answer)


class MemoryCache:
    def __init__(self) -> None:
        self.data: dict[tuple[str, str], list[str]] = {}

    async def get(self, source: str, domain: str) -> list[str] | None:
        return self.data.get((source, domain))

    async def set(self, source: str, domain: str, found: list[str]) -> None:
        self.data[(source, domain)] = found
