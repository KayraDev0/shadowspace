"""One finished scan, loaded in the shape the diff and the report compare.

Asset ids are per scan, so everything here is keyed by `(type, value)`.
"""

import uuid
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from functools import cached_property
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.analyzers.risk_engine import AFFECTED_KEY, Match, Rule, evaluate
from app.collectors.base import BaseCollector
from app.models import Asset, Finding, Investigation, Relation
from app.models.enums import AssetType, Confidence, RelationType, Severity
from app.schemas.diff import SourceState
from app.services.graph import listed_values
from app.services.investigation_runner import AFFECTED_TYPES, finding_subject
from app.services.scan_state import (
    Facts,
    graded_facts,
    incomplete_categories,
    is_incomplete,
    load_raw_facts,
    rule_facts,
)

AssetKey = tuple[str, str]
_HOSTS = (AssetType.DOMAIN.value, AssetType.SUBDOMAIN.value)


@dataclass(frozen=True)
class ScanFinding:
    """A finding reduced to what two scans can share: rule and affected assets."""

    rule_id: str
    category: str
    severity: Severity
    confidence: Confidence
    title_tr: str
    title_en: str
    affected: tuple[AssetKey, ...]
    # Placed by the names in its evidence: an older scan without stored asset ids.
    by_name: bool = False
    evidence: Mapping[str, Any] = field(default_factory=dict)
    explanation_tr: str = ""
    explanation_en: str = ""
    remediation_tr: str = ""
    remediation_en: str = ""


@dataclass
class ScanData:
    investigation: Investigation
    raw: Facts
    rule_facts: Facts
    facts: Facts  # as graded
    statuses: Mapping[str, Any]
    categories: Mapping[str, str]  # collector -> grade category
    assets: dict[AssetKey, dict[str, Any]]
    # (host or address, other end) pairs by relation type, both as keys.
    links: dict[str, set[tuple[AssetKey, AssetKey]]]
    stored: list[ScanFinding]

    # Lookups

    @property
    def domain(self) -> str:
        return self.investigation.domain

    @cached_property
    def incomplete(self) -> frozenset[str]:
        return incomplete_categories(self.statuses, self.categories)

    def key_of(self, value: str) -> AssetKey | None:
        clean = value.lower().rstrip(".")
        for kind in AFFECTED_TYPES:
            if (kind.value, clean) in self.assets:
                return kind.value, clean
        return None

    def subject(self, category: str) -> AssetKey:
        inv = self.investigation
        return AssetType.DOMAIN.value, finding_subject(category, inv.domain, inv.registrable_domain)

    def complete(self, collector: str) -> bool:
        """Ran in this scan and returned everything it was asked for."""
        state = self.statuses.get(collector)
        if state is None or state.get("status") != "done":
            return False
        return not is_incomplete(collector, state, self.categories)

    def source_state(self, collector: str) -> SourceState:
        state = self.statuses.get(collector)
        if state is None:
            return SourceState.ABSENT
        status = state.get("status")
        if status == "skipped" and not state.get("errors"):
            return SourceState.SKIPPED
        if status != "done":
            return SourceState.FAILED
        return SourceState.DONE if self.complete(collector) else SourceState.PARTIAL

    def facts_version(self, collector: str) -> int | None:
        state = self.statuses.get(collector) or {}
        version = state.get("facts_version")
        return version if isinstance(version, int) else None

    def hosts_of(self, kind: str, target: AssetKey) -> set[AssetKey]:
        return {host for host, other in self.links.get(kind, ()) if other == target}

    def targets_of(self, kind: str, host: AssetKey) -> set[AssetKey]:
        return {other for source, other in self.links.get(kind, ()) if source == host}

    def _host_values(self, namespace: str, list_key: str, value_key: str) -> set[str]:
        entries = (self.raw.get(namespace) or {}).get(list_key)
        if not isinstance(entries, list):
            return set()
        return {e[value_key] for e in entries if isinstance(e, Mapping) and e.get(value_key)}

    @cached_property
    def web_hosts(self) -> set[str]:
        return self._host_values("web", "hosts", "host")

    @cached_property
    def tls_hosts(self) -> set[str]:
        return self._host_values("tls", "hosts", "host")

    @cached_property
    def internetdb_addresses(self) -> set[str]:
        entries = (self.raw.get("internetdb") or {}).get("addresses")
        if not isinstance(entries, list):
            return set()
        # `found` false is "no record"; anything else could not be asked.
        return {
            e["ip"] for e in entries if isinstance(e, Mapping) and isinstance(e.get("found"), bool)
        }

    @cached_property
    def _headers(self) -> dict[str, list[str]]:
        found: dict[str, list[str]] = {}
        for entry in (self.raw.get("web") or {}).get("hosts") or []:
            if isinstance(entry, Mapping) and isinstance(entry.get("security_headers"), Mapping):
                headers = entry["security_headers"]
                found[str(entry.get("host"))] = sorted(k for k, v in headers.items() if v)
        return found

    def security_headers(self, host: str) -> list[str] | None:
        """Names of the security headers the host sent; values are not compared."""
        return self._headers.get(host)

    def discarded_names(self) -> frozenset[str]:
        """Names this scan saw but dropped as noise (complete, see `subdomain_facts._listed`)."""
        listed = (self.facts.get("subdomain") or {}).get("discarded")
        entries = listed.get("names") if isinstance(listed, Mapping) else None
        return frozenset(
            e["name"]
            for e in entries or []
            if isinstance(e, Mapping) and isinstance(e.get("name"), str)
        )

    def subdomain_cut(self) -> bool:
        """SUBDOMAIN_MAX left names out, so a name it does not have may still exist."""
        limited = (self.facts.get("subdomain") or {}).get("limited")
        return isinstance(limited, Mapping) and bool(limited.get("skipped"))

    # Findings by the current rules

    def evaluate(self, rules: Sequence[Rule]) -> list[ScanFinding]:
        return [self._from_match(m) for m in evaluate(self.rule_facts, tuple(rules))]

    def _from_match(self, match: Match) -> ScanFinding:
        rule = match.rule
        affected = tuple(
            dict.fromkeys(key for v in match.affected if (key := self.key_of(v)) is not None)
        ) or (self.subject(rule.category),)
        return ScanFinding(
            rule.id,
            rule.category,
            rule.severity,
            rule.confidence,
            rule.title_tr,
            rule.title_en,
            affected,
            evidence=match.evidence,
            explanation_tr=rule.why_it_matters_tr,
            explanation_en=rule.why_it_matters_en,
            remediation_tr=rule.remediation_tr,
            remediation_en=rule.remediation_en,
        )


async def load_scan(
    session: AsyncSession, investigation: Investigation, collectors: Sequence[BaseCollector]
) -> ScanData:
    raw = await load_raw_facts(session, investigation.id, collectors)
    statuses = investigation.collector_status or {}
    rows = (
        await session.execute(
            select(Asset.id, Asset.type, Asset.value, Asset.attributes).where(
                Asset.investigation_id == investigation.id
            )
        )
    ).all()
    keys: dict[uuid.UUID, AssetKey] = {i: (str(t), v) for i, t, v, _ in rows}
    assets = {(str(t), v): dict(attributes or {}) for _, t, v, attributes in rows}

    links: dict[str, set[tuple[AssetKey, AssetKey]]] = defaultdict(set)
    relation_rows = await session.execute(
        select(Relation.source_asset_id, Relation.target_asset_id, Relation.type).where(
            Relation.investigation_id == investigation.id
        )
    )
    for source, target, kind in relation_rows:
        if source in keys and target in keys:
            _link(links, str(kind), keys[source], keys[target])

    findings = (
        await session.scalars(select(Finding).where(Finding.investigation_id == investigation.id))
    ).all()
    scan = ScanData(
        investigation=investigation,
        raw=raw,
        rule_facts=rule_facts(raw),
        facts=graded_facts(raw, statuses),
        statuses=statuses,
        categories={c.name: c.grade_category for c in collectors},
        assets=assets,
        links=dict(links),
        stored=[],
    )
    scan.stored = [_stored(scan, keys, f) for f in findings]
    return scan


# The host (or address) end of each relation type that ties an asset to a host.
_HOST_END = {
    RelationType.RESOLVES_TO.value: _HOSTS,
    RelationType.ISSUED_FOR.value: _HOSTS,
    RelationType.CNAME_TO.value: _HOSTS,
    RelationType.RUNS.value: (*_HOSTS, AssetType.IP.value),
}


def _link(
    links: dict[str, set[tuple[AssetKey, AssetKey]]], kind: str, a: AssetKey, b: AssetKey
) -> None:
    """Stored as (host, other) whatever direction the collector used."""
    hosts = _HOST_END.get(kind)
    if hosts is None or (a[0] in hosts and b[0] not in hosts):
        links[kind].add((a, b))
    elif b[0] in hosts:
        links[kind].add((b, a))


def _stored(scan: ScanData, keys: Mapping[uuid.UUID, AssetKey], finding: Finding) -> ScanFinding:
    evidence = dict(finding.evidence or {})
    ids = evidence.pop(AFFECTED_KEY, None)
    by_name = not isinstance(ids, list)
    if by_name:
        values = listed_values(evidence)
        affected = tuple(dict.fromkeys(k for v in values if (k := scan.key_of(v)) is not None))
    else:
        affected = tuple(
            dict.fromkeys(keys[u] for i in ids if (u := _uuid(i)) is not None and u in keys)
        )
    if not affected:
        own = keys.get(finding.asset_id) if finding.asset_id is not None else None
        affected = (own or scan.subject(finding.category),)
    return ScanFinding(
        finding.rule_id,
        finding.category,
        Severity(finding.severity),
        Confidence(finding.confidence),
        finding.title_tr,
        finding.title_en,
        affected,
        by_name=by_name,
        evidence=evidence,
        explanation_tr=finding.explanation_tr,
        explanation_en=finding.explanation_en,
        remediation_tr=finding.remediation_tr,
        remediation_en=finding.remediation_en,
    )


def _uuid(value: object) -> uuid.UUID | None:
    try:
        return uuid.UUID(str(value))
    except ValueError:
        return None
