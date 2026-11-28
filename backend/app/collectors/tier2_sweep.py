"""Shared by the brute-force and permutation collectors (Tier 2): wildcard detection and a
rate-limited sweep over candidate names.

Queries go through the normal recursive resolver (`ctx.dns`), not straight to the zone's
nameservers:
* Accuracy: the answers are the ones users (and the later Tier 1 steps) see, CNAMEs that
  leave the zone are followed, and with DNSSEC (RFC 8198) the resolver can answer many
  NXDOMAINs from cache instead of asking the target.
* Load: the target's nameservers are only asked on cache misses, and never faster than
  TIER2_DNS_QPS in total.
* Drawback: a name created minutes ago may still be cached as NXDOMAIN (up to the zone's
  SOA minimum TTL, RFC 2308). That is accepted.
"""

import asyncio
import secrets
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

from app.collectors.base import AssetIn, CollectorResult, InvestigationContext
from app.core.dns import DnsAnswer, DnsStatus
from app.core.messages import message
from app.core.tier2 import BudgetExhaustedError, StopReason, Tier2Session
from app.models.enums import AssetType, RelationType

_PROBES = 3
_MIN_AGREEING = 2
_STOP_MESSAGES = {
    StopReason.QUERIES: "tier2_query_limit",
    StopReason.TIME: "tier2_time_budget",
    StopReason.STOPPED: "stopped_by_user",
}


def random_label() -> str:
    # Different from the Tier 1 probes (`ss-`), so Tier 2 traffic is recognisable in logs.
    return f"ss2-{secrets.token_hex(8)}"


@dataclass(frozen=True)
class ZoneWildcard:
    zone: str
    # None: the probes could not tell.
    enabled: bool | None
    addresses: frozenset[str] = frozenset()
    # Random names exist but have no A record.
    no_answer: bool = False

    def matches(self, answer: DnsAnswer) -> bool:
        if not self.enabled:
            return False
        if answer.status is DnsStatus.OK:
            return bool(self.addresses) and set(answer.records) <= self.addresses
        return answer.status is DnsStatus.NO_ANSWER and self.no_answer


async def probe_wildcard(
    session: Tier2Session, zone: str, method: str, label: Callable[[], str] = random_label
) -> ZoneWildcard:
    answers = await asyncio.gather(
        *(session.dns.query(f"{label()}.{zone}", "A", method) for _ in range(_PROBES))
    )
    existing = [a for a in answers if a.status in (DnsStatus.OK, DnsStatus.NO_ANSWER)]
    if len(existing) >= _MIN_AGREEING:
        return ZoneWildcard(
            zone,
            True,
            frozenset(r for a in existing for r in a.records),
            any(a.status is DnsStatus.NO_ANSWER for a in existing),
        )
    missing = sum(a.status is DnsStatus.NXDOMAIN for a in answers)
    return ZoneWildcard(zone, False if missing >= _MIN_AGREEING else None)


@dataclass
class SweepResult:
    found: list[str] = field(default_factory=list)
    queried: int = 0
    wildcard_filtered: int = 0
    failed: int = 0
    stop_reason: StopReason | None = None


async def sweep(
    ctx: InvestigationContext,
    session: Tier2Session,
    candidates: Sequence[tuple[str, ZoneWildcard]],
    method: str,
) -> SweepResult:
    """Ask for the A record of each candidate; names that exist and are not explained by
    their zone's wildcard are found. Stops cleanly when the budget runs out."""
    out = SweepResult()
    queue: asyncio.Queue[tuple[str, ZoneWildcard]] = asyncio.Queue()
    for item in candidates:
        queue.put_nowait(item)
    found: set[str] = set()

    async def worker() -> None:
        while out.stop_reason is None:
            try:
                name, wildcard = queue.get_nowait()
            except asyncio.QueueEmpty:
                return
            try:
                answer = await session.dns.query(name, "A", method)
            except BudgetExhaustedError as exc:
                out.stop_reason = out.stop_reason or exc.reason
                return
            out.queried += 1
            if answer.status is DnsStatus.ERROR:
                out.failed += 1
            elif answer.status is not DnsStatus.NXDOMAIN:
                if wildcard.matches(answer):
                    out.wildcard_filtered += 1
                else:
                    found.add(name)

    workers = max(1, min(ctx.dns.concurrency, len(candidates)))
    await asyncio.gather(*(worker() for _ in range(workers)))
    # Keep the order of the candidates (best first).
    out.found = [name for name, _ in candidates if name in found]
    return out


def stop_warning(reason: StopReason | None) -> list[str]:
    return [message(_STOP_MESSAGES[reason])] if reason is not None else []


def add_names(
    ctx: InvestigationContext, result: CollectorResult, names: Sequence[str], source: str
) -> None:
    root = ctx.root_asset(result)
    for name in names:
        asset = AssetIn(type=AssetType.SUBDOMAIN, value=name, attributes={"sources": [source]})
        result.add_child(root, asset, RelationType.HAS_SUBDOMAIN)


def session_or_skip(ctx: InvestigationContext) -> tuple[Tier2Session | None, CollectorResult]:
    """The Tier 2 session; without one the collector must not do anything."""
    if ctx.tier2 is None:
        return None, CollectorResult(skipped=True, warnings=[message("tier2_not_granted")])
    return ctx.tier2, CollectorResult()


def wildcard_facts(wildcard: ZoneWildcard | None, filtered: int) -> dict[str, Any]:
    return {
        "enabled": None if wildcard is None else wildcard.enabled,
        "filtered": filtered,
    }
