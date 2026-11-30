"""A small authoritative DNS server on 127.0.0.1 for the Tier 2 tests and `make tier2-demo`.

Serves `example.com` zones only (UDP and TCP). Supports wildcard records, CNAMEs inside
the zone, optional AXFR and forced UDP truncation. Never used by the application itself:
the application only asks nameservers at public addresses (`core.tier2`).
"""

import asyncio
import contextlib
import struct
from collections.abc import AsyncIterator
from dataclasses import dataclass, field

import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from app.core.tier2 import Nameserver, ZoneServers

LOOPBACK = "127.0.0.1"
_TTL = 60

Records = dict[str, dict[str, list[str]]]


@dataclass
class FakeZone:
    origin: str
    # name -> rdtype -> values (zone file presentation format; TXT values unquoted).
    records: Records = field(default_factory=dict)
    # rdtype -> values served for any name below the origin that has no records.
    wildcard: dict[str, list[str]] | None = None

    def __post_init__(self) -> None:
        self.records.setdefault(self.origin, {})
        self.records[self.origin].setdefault(
            "SOA", [f"ns1.{self.origin}. hostmaster.{self.origin}. 1 3600 600 86400 60"]
        )

    def add(self, name: str, rdtype: str, value: str) -> None:
        self.records.setdefault(name, {}).setdefault(rdtype, []).append(value)

    def remove(self, name: str, rdtype: str) -> None:
        self.records.get(name, {}).pop(rdtype, None)

    def covers(self, name: str) -> bool:
        return name == self.origin or name.endswith(f".{self.origin}")

    def rrset(self, name: str, rdtype: str, values: list[str]) -> dns.rrset.RRset:
        if rdtype == "TXT":
            values = ['"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"' for v in values]
        return dns.rrset.from_text_list(f"{name}.", _TTL, "IN", rdtype, values)


@dataclass
class FakeDnsServer:
    zones: list[FakeZone]
    allow_axfr: bool = False
    name: str = "ns1.example.com"
    # Names whose UDP answers are sent truncated (TC), so clients must retry over TCP.
    truncate: set[str] = field(default_factory=set)
    queries: list[tuple[str, str, str]] = field(default_factory=list)
    port: int = 0
    _udp: asyncio.DatagramTransport | None = None
    _tcp: asyncio.Server | None = None

    @property
    def nameserver(self) -> Nameserver:
        return Nameserver(self.name, LOOPBACK, self.port)

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        for _ in range(20):
            transport, _ = await loop.create_datagram_endpoint(
                lambda: _Udp(self), local_addr=(LOOPBACK, 0)
            )
            port = transport.get_extra_info("sockname")[1]
            try:
                self._tcp = await asyncio.start_server(self._serve_tcp, LOOPBACK, port)
            except OSError:
                transport.close()
                continue
            self._udp, self.port = transport, port
            return
        raise RuntimeError("no free port for the fake DNS server")

    async def stop(self) -> None:
        if self._udp is not None:
            self._udp.close()
        if self._tcp is not None:
            self._tcp.close()
            await self._tcp.wait_closed()

    def zone_of(self, name: str) -> FakeZone | None:
        matching = [z for z in self.zones if z.covers(name)]
        return max(matching, key=lambda z: len(z.origin), default=None)

    def answer(self, request: dns.message.Message, transport: str) -> list[dns.message.Message]:
        question = request.question[0]
        qname = question.name.to_text(omit_final_dot=True).lower()
        qtype = dns.rdatatype.to_text(question.rdtype)
        self.queries.append((transport, qname, qtype))
        response = dns.message.make_response(request)
        response.flags |= dns.flags.AA
        zone = self.zone_of(qname)
        if zone is None:
            response.set_rcode(dns.rcode.REFUSED)
            return [response]
        if qtype == "AXFR":
            return self._transfer(request, zone, transport)
        if transport == "udp" and qname in self.truncate:
            response.flags |= dns.flags.TC
            return [response]
        self._resolve(response, zone, qname, qtype)
        return [response]

    def _resolve(
        self, response: dns.message.Message, zone: FakeZone, name: str, qtype: str
    ) -> None:
        for _ in range(8):
            node = zone.records.get(name)
            if node is None and zone.wildcard is not None and name != zone.origin:
                node = zone.wildcard
            if node is None:
                if not response.answer:
                    response.set_rcode(dns.rcode.NXDOMAIN)
                response.authority.append(zone.rrset(zone.origin, "SOA", _soa(zone)))
                return
            if qtype in node:
                response.answer.append(zone.rrset(name, qtype, node[qtype]))
                return
            if "CNAME" in node:
                response.answer.append(zone.rrset(name, "CNAME", node["CNAME"]))
                target = node["CNAME"][0].rstrip(".").lower()
                if not zone.covers(target):
                    return
                name = target
                continue
            response.authority.append(zone.rrset(zone.origin, "SOA", _soa(zone)))
            return

    def _transfer(
        self, request: dns.message.Message, zone: FakeZone, transport: str
    ) -> list[dns.message.Message]:
        response = dns.message.make_response(request)
        response.flags |= dns.flags.AA
        if transport != "tcp" or not self.allow_axfr:
            response.set_rcode(dns.rcode.REFUSED)
            return [response]
        soa = zone.rrset(zone.origin, "SOA", _soa(zone))
        response.answer.append(soa)
        for name, node in sorted(zone.records.items()):
            for rdtype, values in sorted(node.items()):
                if name == zone.origin and rdtype == "SOA":
                    continue
                response.answer.append(zone.rrset(name, rdtype, values))
        if zone.wildcard is not None:
            for rdtype, values in sorted(zone.wildcard.items()):
                response.answer.append(zone.rrset(f"*.{zone.origin}", rdtype, values))
        response.answer.append(soa)
        return [response]

    async def _serve_tcp(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                header = await reader.readexactly(2)
                (length,) = struct.unpack("!H", header)
                request = dns.message.from_wire(await reader.readexactly(length))
                for message in self.answer(request, "tcp"):
                    wire = message.to_wire(max_size=65535)
                    writer.write(struct.pack("!H", len(wire)) + wire)
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()


def _soa(zone: FakeZone) -> list[str]:
    return zone.records[zone.origin]["SOA"]


class _Udp(asyncio.DatagramProtocol):
    def __init__(self, server: FakeDnsServer) -> None:
        self.server = server
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        assert isinstance(transport, asyncio.DatagramTransport)
        self.transport = transport

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        try:
            request = dns.message.from_wire(data)
        except Exception:
            return
        for message in self.server.answer(request, "udp"):
            assert self.transport is not None
            self.transport.sendto(message.to_wire(max_size=512), addr)


@dataclass
class StaticLocator:
    """Points every zone at the fake servers. Only tests and the demo script build one."""

    servers: list[FakeDnsServer]
    zone_apex: dict[str, str] = field(default_factory=dict)

    async def locate(self, domain: str) -> ZoneServers:
        zones = [z.origin for s in self.servers for z in s.zones if z.covers(domain)]
        if not zones:
            return ZoneServers(None, error="no_nameservers")
        apex = max(zones, key=len)
        return ZoneServers(apex, tuple(s.nameserver for s in self.servers))


def plain_zone() -> FakeZone:
    """example.com without a wildcard."""
    zone = FakeZone("example.com")
    for name, address in {
        "example.com": "192.0.2.1",
        "www.example.com": "192.0.2.1",
        "mail.example.com": "192.0.2.2",
        "dev.example.com": "192.0.2.3",
        "vpn.example.com": "192.0.2.4",
        "dev-api.example.com": "192.0.2.5",
    }.items():
        zone.add(name, "A", address)
    zone.add("example.com", "NS", "ns1.example.com.")
    zone.add("example.com", "NS", "ns2.example.com.")
    zone.add("ns1.example.com", "A", "192.0.2.53")
    zone.add("ns2.example.com", "A", "192.0.2.54")
    zone.add("blog.example.com", "CNAME", "www.example.com.")
    # Only in the zone: found by a zone transfer, not by the bundled wordlist.
    zone.add("ss-internal-7.example.com", "A", "192.0.2.77")
    return zone


def wildcard_zone() -> FakeZone:
    """wild.example.com, answering every name with 192.0.2.99."""
    zone = FakeZone("wild.example.com", wildcard={"A": ["192.0.2.99"]})
    zone.add("wild.example.com", "NS", "ns1.example.com.")
    zone.add("app.wild.example.com", "A", "192.0.2.10")
    # Same address as the wildcard: indistinguishable, so not counted as found.
    zone.add("www.wild.example.com", "A", "192.0.2.99")
    return zone


@contextlib.asynccontextmanager
async def running(*servers: FakeDnsServer) -> AsyncIterator[tuple[FakeDnsServer, ...]]:
    for server in servers:
        await server.start()
    try:
        yield servers
    finally:
        for server in servers:
            await server.stop()


def resolver_for(server: FakeDnsServer) -> "dns.asyncresolver.Resolver":
    import dns.asyncresolver

    resolver = dns.asyncresolver.Resolver(configure=False)
    resolver.nameservers = [LOOPBACK]
    resolver.port = server.port
    resolver.timeout = 1.0
    resolver.lifetime = 2.0
    return resolver
