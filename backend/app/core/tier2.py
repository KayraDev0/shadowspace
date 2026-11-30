"""Shared limits and network access of Tier 2 (active discovery).

* `Tier2Budget`: one per scan. Queries per second (on top of the DNS client's concurrency
  limit), a total query ceiling, a wall-clock budget and the stop request.
* `Tier2Dns`: the only DNS access of the brute-force and permutation collectors. Every name
  must lie within the verified domain (`core.tiers.ensure_active_name_allowed`).
* `AuthoritativeLocator`, `query_txt`, `zone_transfer`: direct queries to a zone's own
  nameservers, for the ownership check and the AXFR attempt. Only public addresses are
  ever used; there is no setting that points them elsewhere.
"""

import asyncio
import time
from collections import Counter
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Protocol

import dns.asyncquery
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import dns.xfr
import dns.zone

from app.core.dns import DnsAnswer, DnsClient
from app.core.netguard import is_public_ip
from app.core.ratelimit import TokenBucket
from app.core.tiers import Tier2Grant, ensure_active_name_allowed
from app.core.validation import validate_domain

_MAX_NAMESERVERS = 8
_DIRECT_TIMEOUT_S = 3.0
_XFR_LIFETIME_S = 20.0


# The Tier 2 collectors and the fact namespaces they write.
TIER2_COLLECTORS = frozenset({"dns_bruteforce", "permutation", "axfr"})


class StopReason(StrEnum):
    QUERIES = "queries"
    TIME = "time"
    STOPPED = "stopped"


class BudgetExhaustedError(Exception):
    def __init__(self, reason: StopReason) -> None:
        super().__init__(reason.value)
        self.reason = reason


@dataclass(frozen=True)
class Tier2Limits:
    qps: float = 20.0
    max_queries: int = 10_000
    time_budget_s: float = 600.0
    max_permutations: int = 3_000

    def as_dict(self) -> dict[str, float | int]:
        return {
            "tier2_dns_qps": self.qps,
            "tier2_max_queries": self.max_queries,
            "tier2_time_budget_s": self.time_budget_s,
            "tier2_max_permutations": self.max_permutations,
        }


class Tier2Budget:
    def __init__(
        self,
        limits: Tier2Limits,
        stop: asyncio.Event,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self.limits = limits
        self._stop = stop
        self._clock = clock
        self._bucket = TokenBucket(limits.qps, max(1, int(limits.qps)), clock, sleep)
        self._started = clock()
        self._deadline = self._started + limits.time_budget_s
        self.counts: Counter[str] = Counter()
        # Why queries were refused, the first time it happened.
        self.exhausted: StopReason | None = None

    @property
    def total(self) -> int:
        return sum(self.counts.values())

    @property
    def elapsed_s(self) -> float:
        return self._clock() - self._started

    def check(self, *, counting: bool = True) -> None:
        reason: StopReason | None = None
        if self._stop.is_set():
            reason = StopReason.STOPPED
        elif counting and self.total >= self.limits.max_queries:
            reason = StopReason.QUERIES
        elif self._clock() >= self._deadline:
            reason = StopReason.TIME
        if reason is not None:
            self.exhausted = self.exhausted or reason
            raise BudgetExhaustedError(reason)

    async def acquire(self, method: str) -> None:
        """Wait for the rate limit, then count one query of `method`."""
        self.check()
        # Counted before waiting, so concurrent callers cannot overshoot the ceiling.
        self.counts[method] += 1
        try:
            await self._bucket.acquire()
            # This query is already counted; only the stop and the clock matter now.
            self.check(counting=False)
        except BaseException:
            self.counts[method] -= 1
            raise


class Tier2Dns:
    def __init__(self, dns_client: DnsClient, budget: Tier2Budget) -> None:
        self._dns = dns_client
        self.budget = budget

    async def query(self, name: str, rdtype: str, method: str) -> DnsAnswer:
        ensure_active_name_allowed(name)
        await self.budget.acquire(method)
        return await self._dns.query(name, rdtype)


@dataclass(frozen=True)
class Nameserver:
    name: str
    address: str
    port: int = 53

    @property
    def label(self) -> str:
        return f"{self.name} ({self.address})"


@dataclass(frozen=True)
class ZoneServers:
    # The zone apex: the closest name at or above the domain that has NS records.
    zone: str | None
    nameservers: tuple[Nameserver, ...] = ()
    # Message code when no usable nameserver was found.
    error: str | None = None


class NameserverLocator(Protocol):
    async def locate(self, domain: str) -> ZoneServers: ...


@dataclass
class AuthoritativeLocator:
    """Finds a domain's authoritative nameservers through the normal resolver."""

    dns: DnsClient
    max_servers: int = _MAX_NAMESERVERS
    _cache: dict[str, ZoneServers] = field(default_factory=dict)

    async def locate(self, domain: str) -> ZoneServers:
        target = validate_domain(domain)
        name = target.fqdn
        while True:
            answer = await self.dns.query(name, "NS")
            if answer.records:
                return await self._addresses(name, answer.records)
            if not answer.conclusive:
                return ZoneServers(None, error="nameserver_lookup_failed")
            if name == target.registrable_domain:
                return ZoneServers(None, error="no_nameservers")
            name = name.partition(".")[2]

    async def _addresses(self, zone: str, names: tuple[str, ...]) -> ZoneServers:
        hosts = sorted({n.rstrip(".").lower() for n in names})[: self.max_servers]
        answers = await asyncio.gather(
            *(self.dns.query(host, rdtype) for host in hosts for rdtype in ("A", "AAAA"))
        )
        servers: list[Nameserver] = []
        for answer in answers:
            for address in answer.records:
                # A nameserver at a private or loopback address is never contacted.
                if is_public_ip(address):
                    servers.append(Nameserver(answer.name, address))
        if not servers:
            return ZoneServers(zone, error="no_public_nameserver")
        return ZoneServers(zone, tuple(dict.fromkeys(servers)))


class DirectStatus(StrEnum):
    OK = "ok"
    NXDOMAIN = "nxdomain"
    ERROR = "error"


@dataclass(frozen=True)
class DirectAnswer:
    status: DirectStatus
    values: tuple[str, ...] = ()
    error: str | None = None
    # The UDP answer was truncated and the query was repeated over TCP.
    used_tcp: bool = False


async def query_txt(ns: Nameserver, qname: str, timeout: float = _DIRECT_TIMEOUT_S) -> DirectAnswer:
    """TXT of `qname` from one nameserver, without recursion; TCP when UDP is truncated."""
    query = dns.message.make_query(qname, "TXT")
    query.flags &= ~dns.flags.RD
    used_tcp = False
    try:
        response = await dns.asyncquery.udp(query, ns.address, timeout=timeout, port=ns.port)
        if response.flags & dns.flags.TC:
            used_tcp = True
            response = await dns.asyncquery.tcp(query, ns.address, timeout=timeout, port=ns.port)
    except (dns.exception.DNSException, OSError) as exc:
        return DirectAnswer(DirectStatus.ERROR, error=type(exc).__name__, used_tcp=used_tcp)
    rcode = response.rcode()
    if rcode == dns.rcode.NXDOMAIN:
        return DirectAnswer(DirectStatus.NXDOMAIN, used_tcp=used_tcp)
    if rcode != dns.rcode.NOERROR:
        return DirectAnswer(DirectStatus.ERROR, error=dns.rcode.to_text(rcode), used_tcp=used_tcp)
    wanted = dns.name.from_text(qname)
    values = tuple(
        b"".join(rdata.strings).decode("utf-8", errors="replace")
        for rrset in response.answer
        if rrset.name == wanted and rrset.rdtype == dns.rdatatype.TXT
        for rdata in rrset
    )
    return DirectAnswer(DirectStatus.OK, values, used_tcp=used_tcp)


class XfrStatus(StrEnum):
    ALLOWED = "allowed"
    REFUSED = "refused"
    ERROR = "error"


@dataclass(frozen=True)
class XfrRecord:
    name: str
    rdtype: str
    value: str


@dataclass(frozen=True)
class XfrResult:
    status: XfrStatus
    records: tuple[XfrRecord, ...] = ()
    error: str | None = None
    # More records than kept.
    truncated: bool = False


async def zone_transfer(
    ns: Nameserver,
    zone: str,
    *,
    max_records: int,
    lifetime: float = _XFR_LIFETIME_S,
) -> XfrResult:
    """One AXFR attempt against one nameserver."""
    ensure_active_name_allowed(zone)
    holder = dns.zone.Zone(zone)
    try:
        await dns.asyncquery.inbound_xfr(
            ns.address, holder, port=ns.port, timeout=_DIRECT_TIMEOUT_S, lifetime=lifetime
        )
    except dns.xfr.TransferError as exc:
        status = XfrStatus.REFUSED if exc.rcode in _REFUSALS else XfrStatus.ERROR
        return XfrResult(status, error=dns.rcode.to_text(exc.rcode))
    except (dns.exception.DNSException, OSError, EOFError) as exc:
        return XfrResult(XfrStatus.ERROR, error=type(exc).__name__)
    records: list[XfrRecord] = []
    truncated = False
    for name, _ttl, rdata in holder.iterate_rdatas():
        if len(records) >= max_records:
            truncated = True
            break
        absolute = name.derelativize(holder.origin) if holder.origin else name
        records.append(
            XfrRecord(
                absolute.to_text(omit_final_dot=True).lower(),
                dns.rdatatype.to_text(rdata.rdtype),
                rdata.to_text(),
            )
        )
    return XfrResult(XfrStatus.ALLOWED, tuple(records), truncated=truncated)


_REFUSALS = {dns.rcode.REFUSED, dns.rcode.NOTAUTH, dns.rcode.NOTIMP}


@dataclass(frozen=True)
class Wordlist:
    # File name only: paths of the operator's machine are not stored with scans.
    name: str
    source: str  # "bundled" or "custom"
    labels: tuple[str, ...]
    sha256: str
    # Lines that were not a valid DNS label, or repeated.
    rejected: int = 0


@dataclass
class Tier2Session:
    """Everything Tier 2 collectors of one scan share. Exists only with a valid grant."""

    grant: Tier2Grant
    budget: Tier2Budget
    dns: Tier2Dns
    locator: NameserverLocator
    wordlist: Wordlist
    permutation_words: Wordlist

    @property
    def limits(self) -> Tier2Limits:
        return self.budget.limits
