"""Verifies discovered subdomains with DNS and marks wildcard answers. Tier 1.

Only DNS queries are made. The random labels used for wildcard detection are a handful of
probes per zone, not name guessing.
"""

import asyncio
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import Any

from app.collectors.base import (
    AssetIn,
    AssetRef,
    BaseCollector,
    CollectorResult,
    InvestigationContext,
    normalize_hostname,
)
from app.collectors.name_noise import Noise, NoiseDetector
from app.collectors.name_ranking import cut_names
from app.collectors.subdomain_facts import (
    SubdomainStatus,
    Verified,
    build_facts,
    find_noise,
    is_junk_wildcard,
)
from app.core.messages import message
from app.core.netguard import is_public_ip
from app.core.tiers import Tier
from app.models.enums import AssetType, RelationType

_MAX_CNAME_DEPTH = 8
_PROBES = 3
# One odd answer must not turn a zone into a wildcard zone.
_MIN_POSITIVE_PROBES = 2
# Zones below the apex that are probed; the rest are only compared with their parents.
_MAX_PROBED_ZONES = 100
_REPORT_INTERVAL_S = 0.5
# Source of a name this collector asked about on its own.
DNS_SOURCE = "dns"


@dataclass(frozen=True)
class Resolution:
    a: tuple[str, ...] = ()
    aaaa: tuple[str, ...] = ()
    chain: tuple[str, ...] = ()
    failed: bool = False

    @property
    def addresses(self) -> frozenset[str]:
        return frozenset((*self.a, *self.aaaa))


@dataclass(frozen=True)
class Wildcard:
    zone: str
    # None: the probes could not tell.
    enabled: bool | None
    a: frozenset[str] = frozenset()
    aaaa: frozenset[str] = frozenset()
    cnames: frozenset[str] = frozenset()

    def matches(self, answer: Resolution) -> bool:
        if not self.enabled:
            return False
        if self.cnames:
            # Addresses behind a CNAME are often shared by unrelated names (CDNs).
            return bool(self.cnames.intersection(answer.chain))
        return (
            not answer.chain and bool(answer.addresses) and answer.addresses <= (self.a | self.aaaa)
        )


async def resolve_name(ctx: InvestigationContext, name: str) -> Resolution:
    """CNAME chain, A and AAAA of `name`."""
    chain: list[str] = []
    current = name
    failed = False
    while len(chain) < _MAX_CNAME_DEPTH:
        answer = await ctx.dns.query(current, "CNAME")
        failed = failed or not answer.conclusive
        if current == name and answer.status == "nxdomain":
            return Resolution()  # the name does not exist, so nothing else to ask
        if not answer.records:
            break
        target = normalize_hostname(answer.records[0])
        if not target or target == name or target in chain:
            break
        chain.append(target)
        current = target
    a, aaaa = await asyncio.gather(ctx.dns.query(name, "A"), ctx.dns.query(name, "AAAA"))
    failed = failed or not (a.conclusive and aaaa.conclusive)
    return Resolution(a.records, aaaa.records, tuple(chain), failed)


async def probe_wildcard(
    ctx: InvestigationContext, zone: str, label: Callable[[], str]
) -> Wildcard:
    answers = await asyncio.gather(
        *(resolve_name(ctx, f"{label()}.{zone}") for _ in range(_PROBES))
    )
    positive = [r for r in answers if r.addresses or r.chain]
    if len(positive) >= _MIN_POSITIVE_PROBES:
        return Wildcard(
            zone,
            True,
            frozenset(ip for r in positive for ip in r.a),
            frozenset(ip for r in positive for ip in r.aaaa),
            frozenset(target for r in positive for target in r.chain),
        )
    negative = sum(not (r.addresses or r.chain or r.failed) for r in answers)
    return Wildcard(zone, False if negative >= _MIN_POSITIVE_PROBES else None)


class _Wildcards:
    """Probes each zone at most once, shared by all names below it."""

    def __init__(self, ctx: InvestigationContext, label: Callable[[], str]) -> None:
        self._ctx = ctx
        self._label = label
        self.tasks: dict[str, asyncio.Task[Wildcard]] = {}

    async def get(self, zone: str) -> Wildcard:
        task = self.tasks.get(zone)
        if task is None:
            if len(self.tasks) > _MAX_PROBED_ZONES:
                return Wildcard(zone, None)
            task = asyncio.create_task(probe_wildcard(self._ctx, zone, self._label))
            self.tasks[zone] = task
        # One cancelled waiter must not cancel the probe the others wait for.
        return await asyncio.shield(task)

    async def covering_zone(self, name: str, answer: Resolution) -> str | None:
        """The zone whose wildcard explains `answer`; None when no wildcard does."""
        zone = name.partition(".")[2]
        while self._in_scope(zone):
            wildcard = await self.get(zone)
            if wildcard.matches(answer):
                return await self._origin(wildcard)
            zone = zone.partition(".")[2]
        return None

    async def _origin(self, wildcard: Wildcard) -> str:
        """The topmost zone the wildcard is merely inherited from."""
        parent = wildcard.zone.partition(".")[2]
        while self._in_scope(parent):
            above = await self.get(parent)
            if replace(above, zone=wildcard.zone) != wildcard:
                break
            wildcard, parent = above, parent.partition(".")[2]
        return wildcard.zone

    def _in_scope(self, zone: str) -> bool:
        apex = self._ctx.target.registrable_domain
        return zone == apex or zone.endswith(f".{apex}")

    def results(self) -> list[Wildcard]:
        return [
            task.result()
            for _, task in sorted(self.tasks.items())
            if task.done() and not task.cancelled() and task.exception() is None
        ]

    def cancel(self) -> None:
        for task in self.tasks.values():
            task.cancel()


def _random_label() -> str:
    return f"ss-{secrets.token_hex(8)}"


class SubdomainDnsCollector(BaseCollector):
    name = "subdomain_dns"
    # Also covers the noise rules in name_noise.py: raise it when they change, so the diff
    # shows names they newly drop as "method changed" instead of "gone".
    facts_version = 1
    namespace = "subdomain"
    tier = Tier.LIGHT
    timeout_s = 600.0
    consumes_discoveries = True

    def __init__(
        self, label: Callable[[], str] = _random_label, budget_s: float | None = None
    ) -> None:
        self._label = label
        # Stop on our own before the hard timeout, so partial results are kept.
        self._budget_s = self.timeout_s - 15 if budget_s is None else budget_s

    async def collect(self, ctx: InvestigationContext) -> CollectorResult:
        result = CollectorResult()
        ctx.discoveries.clean_residue()
        found = ctx.discoveries.snapshot()
        # Best first, so a run out of time has verified the names that matter most.
        kept = cut_names(found, ctx.target.fqdn, ctx.target.registrable_domain, ctx.subdomain_max)
        discovered = {name: found[name] for name in kept}
        if len(discovered) < len(found):
            ctx.discoveries.over_limit = frozenset(found.keys() - discovered.keys())
            result.warnings.append(
                message(
                    "subdomain_limit",
                    limit=ctx.subdomain_max,
                    dropped=len(found) - len(discovered),
                )
            )

        own = _own_names(ctx, discovered)
        discovered |= {name: [DNS_SOURCE] for name in own}

        wildcards = _Wildcards(ctx, self._label)
        verified: dict[str, Verified] = {}
        try:
            complete = await self._verify(ctx, discovered, wildcards, verified)
        finally:
            wildcards.cancel()

        # Names we did not get to stay listed, marked as unknown.
        items = [
            verified.get(name)
            or Verified(name, SubdomainStatus.UNRESOLVED, tuple(sources), dns_error=True)
            for name, sources in discovered.items()
        ]
        # A name asked about on our own is only listed when it has a record.
        missing = {i.name: i for i in items if i.name in own and not i.has_dns_record}
        items = [i for i in items if i.name not in missing]
        for name, item in missing.items():
            verified.pop(name, None)
            if item.dns_error:
                result.warnings.append(message("target_dns_failed", name=name))
        if not complete:
            total = len(discovered) - len(missing)
            result.warnings.append(
                message("verification_incomplete", checked=len(verified), total=total)
            )
        failures = sum(item.dns_error for item in verified.values())
        if failures:
            target = result.errors if failures == len(verified) else result.warnings
            target.append(message("subdomain_dns_failures", count=failures))

        apex = ctx.target.registrable_domain
        noise = find_noise(items, apex, ctx.discoveries.encoding_suspects)
        ctx.discoveries.discarded.update(noise.discarded)
        items = [item for item in items if item.name not in noise.discarded]
        apex_wildcard = next((w for w in wildcards.results() if w.zone == apex), None)
        result.raw = build_facts(
            items,
            apex,
            _wildcard_facts(wildcards.results(), apex_wildcard),
            ctx.discoveries.discarded,
            len(noise.suspicious),
        )
        # What SUBDOMAIN_MAX left unverified.
        result.raw["limited"] = {"selected": len(kept), "skipped": len(found) - len(kept)}
        _add_assets(ctx, result, items, noise.suspicious, _junk_wildcards(ctx, items))
        return result

    async def _verify(
        self,
        ctx: InvestigationContext,
        discovered: dict[str, list[str]],
        wildcards: _Wildcards,
        verified: dict[str, Verified],
    ) -> bool:
        """Fill `verified`; False when the time budget ran out first."""
        pending = iter(discovered.items())
        resolved = 0
        reported = 0.0

        def stats() -> dict[str, int]:
            return {
                "found": len(ctx.discoveries),
                "total": len(discovered),
                "checked": len(verified),
                "resolved": resolved,
            }

        async def worker() -> None:
            nonlocal resolved, reported
            for name, sources in pending:
                item = await _verify_one(ctx, wildcards, name, tuple(sources))
                verified[name] = item
                resolved += item.status is SubdomainStatus.RESOLVED
                now = time.monotonic()
                if now - reported >= _REPORT_INTERVAL_S:
                    reported = now
                    await ctx.report(stats(), len(verified) / len(discovered))

        await ctx.report(stats(), 0.0)
        complete = True
        try:
            async with asyncio.timeout(self._budget_s) as budget:
                # The apex is checked even when there is nothing else to verify.
                await wildcards.get(ctx.target.registrable_domain)
                async with asyncio.TaskGroup() as group:
                    for _ in range(min(ctx.dns.concurrency, len(discovered))):
                        group.create_task(worker())
        except TimeoutError:
            if not budget.expired():
                raise
            complete = False
        await ctx.report(stats(), 1.0)
        return complete


def _own_names(ctx: InvestigationContext, discovered: dict[str, list[str]]) -> list[str]:
    """`www` of the investigated name and of its apex, looked up in every investigation."""
    fqdn = ctx.target.fqdn
    names = dict.fromkeys(
        f"www.{base}"
        for base in (fqdn, ctx.target.registrable_domain)
        if not base.startswith("www.")
    )
    return [
        n for n in names if n != fqdn and n not in discovered and n not in ctx.discoveries.discarded
    ]


def _junk_wildcards(ctx: InvestigationContext, items: list[Verified]) -> set[str]:
    detector = NoiseDetector(ctx.target.registrable_domain, resolved=(), trusted=())
    suspects = ctx.discoveries.encoding_suspects
    return {i.name for i in items if is_junk_wildcard(i, detector, suspects)}


async def _verify_one(
    ctx: InvestigationContext, wildcards: _Wildcards, name: str, sources: tuple[str, ...]
) -> Verified:
    answer = await resolve_name(ctx, name)
    found = bool(answer.addresses or answer.chain)
    zone = await wildcards.covering_zone(name, answer) if found else None
    if zone:
        status = SubdomainStatus.WILDCARD
    elif answer.addresses:
        status = SubdomainStatus.RESOLVED
    else:
        status = SubdomainStatus.UNRESOLVED
    return Verified(
        name,
        status,
        sources,
        answer.a,
        answer.aaaa,
        answer.chain,
        dns_error=answer.failed and not answer.addresses,
        wildcard_zone=zone,
    )


def _wildcard_facts(probed: list[Wildcard], apex: Wildcard | None) -> dict[str, Any]:
    # A zone answering exactly like a parent zone only inherits the parent's wildcard.
    enabled_zones = {w.zone: w for w in probed if w.enabled}
    zones = [
        {
            "zone": w.zone,
            "a": sorted(w.a),
            "aaaa": sorted(w.aaaa),
            "cname": sorted(w.cnames),
        }
        for w in enabled_zones.values()
        if not any(
            w.zone.endswith(f".{name}") and replace(other, zone=w.zone) == w
            for name, other in enabled_zones.items()
        )
    ]
    enabled = True if zones else (None if apex is None else apex.enabled)
    return {"enabled": enabled, "zones": zones[:20]}


def _attributes(item: Verified, suspicion: Noise | None) -> dict[str, Any]:
    attributes: dict[str, Any] = {
        "sources": list(item.sources),
        "status": item.status.value,
        "a": list(item.a),
        "aaaa": list(item.aaaa),
        "cname_chain": list(item.cname_chain),
        "confidence": item.confidence.value,
    }
    if suspicion:
        attributes["suspicious"] = True
        attributes["suspicion"] = {"reason": suspicion.reason.value, "related": suspicion.related}
    if item.dns_error:
        attributes["dns_error"] = True
    return attributes


def _add_assets(
    ctx: InvestigationContext,
    result: CollectorResult,
    items: list[Verified],
    suspicious: dict[str, Noise],
    junk: set[str],
) -> None:
    root = ctx.root_asset(result)
    apex = ctx.target.registrable_domain
    apex_ref = AssetRef(type=AssetType.DOMAIN, value=apex)
    nodes: dict[str, AssetRef] = {
        apex: apex_ref,
        root.value: root,
    }

    def add_name(item: Verified) -> AssetRef:
        attributes = _attributes(item, suspicious.get(item.name))
        asset = AssetIn(type=AssetType.SUBDOMAIN, value=item.name, attributes=attributes)
        result.assets.append(asset)
        nodes[item.name] = asset.ref
        return asset.ref

    for item in items:
        ref = add_name(item)
        attributes = result.assets[-1].attributes
        if item.wildcard_zone:
            attributes["wildcard_zone"] = item.wildcard_zone
        if archived := ctx.discoveries.archived_urls.get(item.name):
            attributes["archived_urls"] = archived
        if item.name in junk:
            attributes["junk_wildcard"] = True
        if item.sources == (DNS_SOURCE,):
            # No source reported it, so nothing else links it to the apex.
            result.add_child(apex_ref, AssetIn(**ref.model_dump()), RelationType.HAS_SUBDOMAIN)

    for item in items:
        previous = nodes[item.name]
        for index, target in enumerate(item.cname_chain):
            node = nodes.get(target)
            if node is None:
                if target.endswith(f".{apex}"):
                    # A name only seen as a CNAME target: the rest of the chain is its own.
                    derived = replace(
                        item,
                        name=target,
                        sources=("cname",),
                        cname_chain=item.cname_chain[index + 1 :],
                    )
                    node = add_name(derived)
                    result.add_child(
                        apex_ref, AssetIn(**node.model_dump()), RelationType.HAS_SUBDOMAIN
                    )
                else:
                    external = AssetIn(
                        type=AssetType.DOMAIN, value=target, attributes={"external": True}
                    )
                    result.assets.append(external)
                    node = nodes[target] = external.ref
            result.add_child(previous, AssetIn(**node.model_dump()), RelationType.CNAME_TO)
            previous = node
        # Addresses belong to the end of the chain.
        for addresses, version in ((item.a, 4), (item.aaaa, 6)):
            for address in addresses:
                ip = AssetIn(
                    type=AssetType.IP,
                    value=address,
                    attributes={"version": version, "public": is_public_ip(address)},
                )
                result.add_child(previous, ip, RelationType.RESOLVES_TO)
