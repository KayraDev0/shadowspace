"""Chooses which hosts may be contacted, once, for every collector that needs them. Tier 1.

Only names with high confidence whose addresses are all public are eligible. The only
requests made here are DNS lookups of the investigated domain itself.
"""

import asyncio
from collections import Counter
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from app.collectors.base import AssetIn, BaseCollector, CollectorResult, InvestigationContext
from app.collectors.hostname_cleanup import ARCHIVE_SOURCE
from app.collectors.name_ranking import (
    PER_PATTERN,
    essential_names,
    pattern_of,
    sort_key,
    source_families,
)
from app.collectors.subdomain_dns_collector import resolve_name
from app.collectors.subdomain_facts import CERT_SOURCES, NameConfidence, SubdomainStatus
from app.core.messages import message
from app.core.netguard import is_public_ip
from app.core.tiers import Tier
from app.models.enums import AssetType

# Most addresses looked up in the passive sources (InternetDB, ASN).
MAX_ADDRESSES = 200
# A wildcard address may serve thousands of names; per-address facts list only the first
# (contacted names come first) next to the total.
MAX_NAMES_PER_ADDRESS = 20


class Contact(StrEnum):
    SELECTED = "selected"
    # Only weakly sourced wildcard names that are not contacted: the wildcard's
    # representative stands for them.
    WILDCARD_SKIPPED = "wildcard_skipped"
    OVER_LIMIT = "over_limit"
    # At least one address is not public; never contacted.
    NON_PUBLIC = "non_public"


@dataclass(frozen=True)
class Host:
    name: str
    asset_type: AssetType
    addresses: tuple[str, ...]
    cname_chain: tuple[str, ...] = ()
    sources: tuple[str, ...] = ()
    wildcard: bool = False
    # The zone of that wildcard record; the parent name when unknown.
    zone: str = ""
    archived_urls: int = 0
    junk: bool = False

    @property
    def wildcard_zone(self) -> str:
        return self.zone or self.name.partition(".")[2]


@dataclass(frozen=True)
class WildcardGroup:
    """Weakly sourced names of one wildcard that are going to be contacted."""

    zone: str
    # Its answer is taken to be what the wildcard serves by default.
    representative: str
    # The others, most archived URLs first.
    members: tuple[str, ...]


@dataclass(frozen=True)
class Selection:
    hosts: tuple[Host, ...]
    # name -> why it is or is not contacted
    contact: dict[str, Contact]
    groups: tuple[WildcardGroup, ...] = ()


# Share of the limit kept for weakly sourced wildcard names. Places nobody else needs go to
# them as well.
_WEAK_WILDCARD_SHARE = 0.2
# Share of the limit open to wildcard names that only certificate logs mention.
_CERT_WILDCARD_SHARE = 0.5
# Most patterns listed in the scan data and in the warning.
_MAX_PATTERNS = 20
_PATTERNS_IN_WARNING = 3


def needs_representative(host: Host, essential: tuple[str, ...]) -> bool:
    """A wildcard name nothing but the web archive (or nothing at all) vouches for.

    A server may present a different certificate and site for every name, so names that
    an independent source reports are candidates on their own.
    """
    return host.wildcard and host.name not in essential and not source_families(host.sources)


def priority(host: Host, essential: tuple[str, ...]) -> tuple[int, int, int, str]:
    """The investigated name and `www`, multi-source names, names with their own record,
    single-source wildcard names, then wildcard representatives."""
    return sort_key(host.name, host.sources, essential, own_record=not host.wildcard)


def _certificate_wildcard(host: Host) -> bool:
    return host.wildcard and bool(host.sources) and set(host.sources) <= CERT_SOURCES


class _Picker:
    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.cert_limit = int(limit * _CERT_WILDCARD_SHARE)
        self.chosen: dict[str, Host] = {}
        self.addresses: set[str] = set()
        self._patterns: Counter[str] = Counter()
        self._cert_wildcards = 0

    def take(self, host: Host, *, per_pattern: bool, essential: bool = False) -> None:
        if host.name in self.chosen or len(self.chosen) >= self.limit:
            return
        pattern = pattern_of(host.name)
        if not essential:
            if per_pattern and self._patterns[pattern] >= PER_PATTERN:
                return
            if _certificate_wildcard(host):
                if self._cert_wildcards >= self.cert_limit:
                    return
                self._cert_wildcards += 1
        self.chosen[host.name] = host
        self.addresses.update(host.addresses)
        self._patterns[pattern] += 1


def select_hosts(candidates: Sequence[Host], fqdn: str, apex: str, limit: int) -> Selection:
    """Ranked and diverse: the best names first, then every address once, then the rest
    with at most a few names per numbered pattern. A share is kept for the weakly sourced
    names of wildcards."""
    essential = essential_names(fqdn, apex)
    contact: dict[str, Contact] = {}
    pool: list[Host] = []
    weak: dict[str, list[Host]] = {}
    for host in sorted(candidates, key=lambda h: priority(h, essential)):
        if not all(is_public_ip(address) for address in host.addresses):
            contact[host.name] = Contact.NON_PUBLIC
        elif not needs_representative(host, essential):
            pool.append(host)
        elif host.junk:
            contact[host.name] = Contact.WILDCARD_SKIPPED
        else:
            weak.setdefault(host.wildcard_zone, []).append(host)

    # The name the archive saw least is the one most likely to get the default answer.
    representatives = {
        zone: min(members, key=lambda h: (h.archived_urls, h.name))
        for zone, members in sorted(weak.items())
    }
    first = list(representatives.values())
    # Only names the archive saw are worth contacting one by one.
    ranked = sorted(
        (
            host
            for zone, members in weak.items()
            for host in members
            if host != representatives[zone] and ARCHIVE_SOURCE in host.sources
        ),
        key=lambda h: (-h.archived_urls, h.name),
    )

    picker = _Picker(limit)
    for host in pool:
        if host.name in essential:
            picker.take(host, per_pattern=False, essential=True)
    reserved = min(int(limit * _WEAK_WILDCARD_SHARE), len(first) + len(ranked))
    picker.limit = limit - reserved
    # Each address at least once, preferably without breaking the pattern limit.
    for per_pattern in (True, False):
        for host in pool:
            if set(host.addresses) - picker.addresses:
                picker.take(host, per_pattern=per_pattern)
    # Then by rank; patterns may take more only if places are left over.
    for per_pattern in (True, False):
        for host in pool:
            picker.take(host, per_pattern=per_pattern)
    picker.limit = limit
    for host in first:
        picker.take(host, per_pattern=False)
    for per_pattern in (True, False):
        for host in ranked:
            picker.take(host, per_pattern=per_pattern)

    for host in (*pool, *first):
        chosen = host.name in picker.chosen
        contact[host.name] = Contact.SELECTED if chosen else Contact.OVER_LIMIT
    for host in (h for members in weak.values() for h in members):
        if host.name in picker.chosen:
            contact[host.name] = Contact.SELECTED
        else:
            contact.setdefault(host.name, Contact.WILDCARD_SKIPPED)

    groups = []
    for zone, representative in representatives.items():
        members = tuple(
            h.name for h in ranked if h.wildcard_zone == zone and h.name in picker.chosen
        )
        if representative.name in picker.chosen and members:
            groups.append(WildcardGroup(zone, representative.name, members))
    selected = tuple(host for host in (*pool, *first, *ranked) if host.name in picker.chosen)
    return Selection(selected, contact, tuple(groups))


def pattern_summary(selection: Selection) -> list[dict[str, Any]]:
    """Numbered patterns of which not every name is contacted, largest first."""
    totals: Counter[str] = Counter()
    chosen: Counter[str] = Counter()
    for name, state in selection.contact.items():
        pattern = pattern_of(name)
        totals[pattern] += 1
        chosen[pattern] += state is Contact.SELECTED
    return [
        {"pattern": pattern, "selected": chosen[pattern], "total": total}
        for pattern, total in sorted(totals.items(), key=lambda item: (-item[1], item[0]))
        if "#" in pattern.partition(".")[0] and total > PER_PATTERN and chosen[pattern] < total
    ][:_MAX_PATTERNS]


class TargetsCollector(BaseCollector):
    name = "targets"
    namespace = "targets"
    tier = Tier.LIGHT
    timeout_s = 60.0
    depends_on = ("subdomain_dns",)

    async def collect(self, ctx: InvestigationContext) -> CollectorResult:
        result = CollectorResult()
        candidates = {h.name: h for h in _discovered(ctx.results.get("subdomain_dns"))}
        discovered = set(candidates)
        fqdn, apex = ctx.target.fqdn, ctx.target.registrable_domain
        for name in dict.fromkeys((fqdn, apex)):
            answer = await resolve_name(ctx, name)
            if answer.addresses:
                candidates[name] = Host(
                    name,
                    AssetType.DOMAIN,
                    (*answer.a, *answer.aaaa),
                    answer.chain,
                    candidates[name].sources if name in candidates else (),
                )
            elif answer.failed:
                result.warnings.append(message("target_dns_failed", name=name))

        selection = select_hosts(list(candidates.values()), fqdn, apex, ctx.host_limit)
        counts = {state.value: 0 for state in Contact}
        for name, state in selection.contact.items():
            counts[state.value] += 1
            attributes = {"contact": state.value}
            asset_type = candidates[name].asset_type
            result.assets.append(AssetIn(type=asset_type, value=name, attributes=attributes))
            if asset_type is AssetType.DOMAIN and name in discovered:
                result.assets.append(
                    AssetIn(type=AssetType.SUBDOMAIN, value=name, attributes=attributes)
                )
        patterns = pattern_summary(selection) if counts[Contact.OVER_LIMIT] else []
        if counts[Contact.OVER_LIMIT]:
            result.warnings.append(
                message("host_limit", limit=ctx.host_limit, skipped=counts[Contact.OVER_LIMIT])
            )
        if patterns:
            summary = ", ".join(
                f"{p['pattern'].removesuffix(f'.{apex}')}: {p['selected']}/{p['total']}"
                for p in patterns[:_PATTERNS_IN_WARNING]
            )
            result.warnings.append(message("host_patterns", summary=summary))

        addresses = _addresses(selection, candidates)
        found_addresses = len(addresses)
        if len(addresses) > MAX_ADDRESSES:
            result.warnings.append(message("address_limit", limit=MAX_ADDRESSES))
            addresses = dict(list(addresses.items())[:MAX_ADDRESSES])
        result.raw = {
            # Kept so that a later rescan can say whether it would run differently.
            "limits": {"host_limit": ctx.host_limit, "subdomain_max": ctx.subdomain_max},
            "address_limit": {
                "selected": len(addresses),
                "skipped": found_addresses - len(addresses),
            },
            "counts": {"eligible": len(selection.contact), **counts},
            "selected": [h.name for h in selection.hosts],
            "patterns": patterns,
            "wildcard_skipped": sorted(
                n for n, s in selection.contact.items() if s is Contact.WILDCARD_SKIPPED
            ),
        }
        result.artifacts = {
            "hosts": selection.hosts,
            "addresses": addresses,
            "wildcard_groups": selection.groups,
        }
        await ctx.report({"found": len(selection.hosts)}, 1.0)
        return result


def _discovered(verification: CollectorResult | None) -> list[Host]:
    if verification is None:
        return []
    hosts = []
    for asset in verification.assets:
        attributes = asset.attributes
        if asset.type is not AssetType.SUBDOMAIN:
            continue
        addresses = (*attributes.get("a", ()), *attributes.get("aaaa", ()))
        if attributes.get("confidence") != NameConfidence.HIGH or not addresses:
            continue
        hosts.append(
            Host(
                asset.value,
                AssetType.SUBDOMAIN,
                addresses,
                tuple(attributes.get("cname_chain", ())),
                tuple(attributes.get("sources", ())),
                wildcard=attributes.get("status") == SubdomainStatus.WILDCARD,
                zone=attributes.get("wildcard_zone", ""),
                archived_urls=attributes.get("archived_urls", 0),
                junk=attributes.get("junk_wildcard", False),
            )
        )
    return hosts


def _addresses(selection: Selection, candidates: dict[str, Host]) -> dict[str, tuple[str, ...]]:
    """Public address -> names resolving to it, selected hosts' addresses first."""
    chosen = [h.name for h in selection.hosts]
    others = sorted(set(selection.contact) - set(chosen))
    found: dict[str, list[str]] = {}
    for name in (*chosen, *others):
        for address in candidates[name].addresses:
            if is_public_ip(address):
                found.setdefault(address, []).append(name)
    return {address: tuple(names) for address, names in found.items()}


def listed_names(names: Sequence[str]) -> dict[str, Any]:
    return {"hosts": list(names[:MAX_NAMES_PER_ADDRESS]), "host_count": len(names)}


def selected_hosts(ctx: InvestigationContext) -> tuple[Host, ...]:
    targets = ctx.results.get(TargetsCollector.name)
    hosts: tuple[Host, ...] = targets.artifacts.get("hosts", ()) if targets else ()
    return hosts


def known_addresses(ctx: InvestigationContext) -> dict[str, tuple[str, ...]]:
    targets = ctx.results.get(TargetsCollector.name)
    found: dict[str, tuple[str, ...]] = targets.artifacts.get("addresses", {}) if targets else {}
    return found


async def for_each_host(
    ctx: InvestigationContext,
    hosts: Sequence[Host],
    work: Callable[[Host], Awaitable[None]],
    *,
    concurrency: int,
    budget_s: float,
) -> int:
    """Run `work` for the hosts in priority order; returns how many finished in time.

    Stopping on its own, before the collector timeout, keeps the partial results.
    `work` must handle the errors of its host.
    """
    pending = iter(hosts)
    done = 0

    async def worker() -> None:
        nonlocal done
        for host in pending:
            await work(host)
            done += 1
            await ctx.report({"total": len(hosts), "checked": done}, done / len(hosts))

    if not hosts:
        return 0
    try:
        async with asyncio.timeout(budget_s) as budget, asyncio.TaskGroup() as group:
            for _ in range(min(concurrency, len(hosts))):
                group.create_task(worker())
    except TimeoutError:
        if not budget.expired():
            raise
    return done
