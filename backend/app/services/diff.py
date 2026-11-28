"""What changed between two scans of the same domain. Computed on request, never stored.

Something one scan could not have seen (a failed source, a limit, a host not checked,
data an older collector did not record) is "not comparable", never "gone" or "fixed".
"""

from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from functools import cache
from typing import Any

from app.analyzers.grading import CategoryGrade
from app.analyzers.risk_engine import Rule, default_rules
from app.collectors.base import BaseCollector
from app.core.tier2 import TIER2_COLLECTORS
from app.core.tiers import Tier
from app.models.enums import AssetType, Confidence, RelationType, Severity
from app.schemas.api import CoverageOut, InvestigationSummary, SeverityCounts
from app.schemas.diff import (
    AssetDiff,
    AssetRefOut,
    AttributeChange,
    Change,
    CoverageDiff,
    DiffCounts,
    DiffMode,
    DiffOut,
    FindingDiff,
    FindingMatching,
    FindingNote,
    GradeDiff,
    LimitDiff,
    NotComparable,
    RulesetCheck,
    ScopeDiff,
    SourceDiff,
    SourceState,
)
from app.services.diff_summary import summarize
from app.services.scan_data import AssetKey, ScanData, ScanFinding
from app.services.scan_limits import recorded_limits
from app.services.scan_state import scan_grades

_HOSTS = (AssetType.DOMAIN.value, AssetType.SUBDOMAIN.value)
_TYPE_ORDER = [t.value for t in AssetType]
_CHANGE_ORDER = [Change.NEW, Change.CHANGED, Change.GONE]
_SEVERITY_RANK = {s: i for i, s in enumerate(Severity)}
_FINDING_ORDER = {
    Change.NEW: 0,
    Change.SEVERITY_CHANGED: 1,
    Change.RESOLVED: 2,
    Change.PERSISTING: 3,
}
# Where a host-level finding's data comes from: the set of hosts that source checked.
_CHECKED_BY = {"web": "web_hosts", "tls": "tls_hosts", "exposure": "internetdb_addresses"}
# Collectors behind the "could this scan have seen it" question, per asset type.
_PRODUCERS: dict[str, tuple[str, ...]] = {
    AssetType.MX.value: ("email", "dns"),
    AssetType.TXT.value: ("email", "dns"),
    AssetType.NS.value: ("dns", "rdap"),
    AssetType.ASN.value: ("asn",),
}

FindingKey = tuple[str, AssetKey]


@dataclass(frozen=True)
class DiffOptions:
    mode: DiffMode = DiffMode.CURRENT_RULES
    include_low_confidence: bool = False
    asset_limit: int = 1000


def diff_scans(
    head: ScanData,
    base: ScanData,
    rules: Sequence[Rule],
    collectors: Sequence[BaseCollector],
    options: DiffOptions | None = None,
) -> DiffOut:
    options = options or DiffOptions()
    active = [r for r in rules if not r.deprecated]
    evaluated = {id(s): s.evaluate(active) for s in (head, base)}
    if options.mode is DiffMode.CURRENT_RULES:
        head_findings, base_findings = evaluated[id(head)], evaluated[id(base)]
    else:
        head_findings, base_findings = head.stored, base.stored

    method_changed = _method_changed(head, base)
    categories_changed = _categories(head, method_changed)
    categories_unknown = _categories(head, _method_unknown(head, base))

    assets = _asset_diffs(head, base, options.include_low_confidence)
    findings = _finding_diffs(
        head,
        base,
        head_findings,
        base_findings,
        active,
        evaluated[id(head)],
        evaluated[id(base)],
        options.mode,
        categories_changed,
        categories_unknown,
    )
    head_grades = scan_grades(head_findings, head.facts, head.statuses, collectors)
    base_grades = scan_grades(base_findings, base.facts, base.statuses, collectors)
    grades = _grade_diffs(head, base, head_grades, base_grades, categories_changed)
    scope = _scope(head, base, head_grades, base_grades, collectors, method_changed)

    listed = sorted(
        assets,
        key=lambda a: (
            not a.comparable,
            _CHANGE_ORDER.index(a.change),
            _TYPE_ORDER.index(a.type) if a.type in _TYPE_ORDER else 99,
            a.value,
        ),
    )
    counts = _counts(assets, findings, grades)
    return DiffOut(
        head=InvestigationSummary.model_validate(head.investigation),
        base=InvestigationSummary.model_validate(base.investigation),
        mode=options.mode,
        include_low_confidence=options.include_low_confidence,
        matching=_matching(options.mode, head_findings, base_findings),
        ruleset=RulesetCheck(
            base_matches_stored=_same_findings(evaluated[id(base)], base.stored),
            head_matches_stored=_same_findings(evaluated[id(head)], head.stored),
        ),
        summary=summarize(counts, grades, method_known=scope.method_known),
        scope=scope,
        grades=grades,
        findings=findings,
        assets=listed[: options.asset_limit],
        assets_total=len(listed),
        assets_truncated=len(listed) > options.asset_limit,
    )


# Assets


def _hidden(attributes: Mapping[str, Any] | None) -> bool:
    return attributes is not None and attributes.get("confidence") == Confidence.LOW.value


def _asset_diffs(head: ScanData, base: ScanData, include_low: bool) -> list[AssetDiff]:
    diffs: list[AssetDiff] = []
    for key in head.assets.keys() | base.assets.keys():
        before, after = base.assets.get(key), head.assets.get(key)
        if (
            not include_low
            and (before is None or _hidden(before))
            and (after is None or _hidden(after))
        ):
            continue
        kind, value = key
        if before is not None and after is not None:
            changes = _attribute_changes(base, head, key)
            if changes:
                diffs.append(
                    AssetDiff(
                        type=kind,
                        value=value,
                        change=Change.CHANGED,
                        comparable=True,
                        changes=changes,
                    )
                )
        elif after is not None:
            reason = _filtered_reason(base, key, head) or _unseen_reason(base, key, head)
            diffs.append(
                AssetDiff(
                    type=kind,
                    value=value,
                    change=Change.NEW,
                    comparable=reason is None,
                    reason=reason,
                )
            )
        else:
            reason = _filtered_reason(head, key, base) or _unseen_reason(head, key, base)
            diffs.append(
                AssetDiff(
                    type=kind,
                    value=value,
                    change=Change.GONE,
                    comparable=reason is None,
                    reason=reason,
                )
            )
    return diffs


def _attribute_changes(base: ScanData, head: ScanData, key: AssetKey) -> list[AttributeChange]:
    before, after = _tracked(base, key), _tracked(head, key)
    return [
        AttributeChange(field=name, before=before[name], after=after[name])
        for name in before
        if name in after and before[name] != after[name]
    ]


def _tracked(scan: ScanData, key: AssetKey) -> dict[str, Any]:
    """The attributes worth comparing, only those this scan actually looked at."""
    kind, value = key
    attributes = scan.assets.get(key) or {}
    tracked: dict[str, Any] = {}
    if kind in _HOSTS:
        subdomain = kind == AssetType.SUBDOMAIN.value
        if scan.complete("dns") and (not subdomain or scan.complete("subdomain_dns")):
            tracked["addresses"] = sorted(
                v
                for t, v in scan.targets_of(RelationType.RESOLVES_TO.value, key)
                if t == AssetType.IP.value
            )
            if subdomain:
                tracked["status"] = attributes.get("status")
                tracked["cname_chain"] = list(attributes.get("cname_chain") or [])
        # Older scans did not rate names: absent is not "high".
        if subdomain and "confidence" in attributes:
            tracked["confidence"] = attributes["confidence"]
        if value in scan.web_hosts:
            tracked["http_status"] = (attributes.get("http") or {}).get("status")
            headers = scan.security_headers(value)
            if headers is not None:
                tracked["security_headers"] = headers
            if scan.complete("tech"):
                # Several sources may report the same product.
                tracked["technologies"] = sorted(
                    {
                        " ".join(filter(None, (t.get("name"), t.get("version"))))
                        for t in attributes.get("technologies") or []
                        if isinstance(t, Mapping)
                    }
                )
        if value in scan.tls_hosts:
            tracked["tls_status"] = (attributes.get("tls") or {}).get("status")
            certs = sorted(scan.targets_of(RelationType.ISSUED_FOR.value, key))
            tracked["certificate"] = [v for _, v in certs]
            tracked["certificate_expires"] = sorted(
                str((scan.assets.get(c) or {}).get("not_after")) for c in certs
            )
    elif kind == AssetType.IP.value and value in scan.internetdb_addresses:
        internetdb = attributes.get("internetdb") or {}
        tracked["ports"] = sorted(internetdb.get("ports") or [])
        tracked["cves"] = sorted(internetdb.get("cves") or [])
    elif kind == AssetType.MX.value:
        tracked["priority"] = attributes.get("priority")
    return tracked


@cache
def tier2_rule_ids() -> frozenset[str]:
    """Rules that only read facts of Tier 2 collectors (e.g. DNS-003, open AXFR)."""
    return frozenset(
        rule.id
        for rule in default_rules()
        if all(field.split(".", 1)[0] in TIER2_COLLECTORS for field in rule.condition.fields())
    )


def _without_tier2(scan: ScanData) -> bool:
    return scan.investigation.allowed_tier < Tier.ACTIVE


def _source_reason(scan: ScanData, collectors: Iterable[str]) -> NotComparable | None:
    """None when at least one of the collectors fully ran in this scan."""
    names = list(collectors)
    if any(scan.complete(name) for name in names):
        return None
    if names and set(names) <= TIER2_COLLECTORS and _without_tier2(scan):
        return NotComparable.TIER_CHANGED
    if any(name in scan.statuses for name in names):
        return NotComparable.SOURCE_FAILED
    return NotComparable.SOURCE_MISSING


def _unseen_reason(scan: ScanData, key: AssetKey, other: ScanData) -> NotComparable | None:
    """Why `scan` might not show an asset `other` has; None if it would have shown it."""
    kind = key[0]
    attributes = other.assets.get(key) or {}
    if kind == AssetType.DOMAIN.value:
        return None
    if kind == AssetType.SUBDOMAIN.value:
        return _subdomain_reason(scan, attributes)
    if kind == AssetType.IP.value:
        hosts = other.hosts_of(RelationType.RESOLVES_TO.value, key)
        for host in hosts:
            if host[0] == AssetType.SUBDOMAIN.value and (
                reason := _subdomain_reason(scan, other.assets.get(host) or {})
            ):
                return reason
        return _source_reason(scan, ["dns"])
    if kind == AssetType.CERT.value:
        names = {v for _, v in other.hosts_of(RelationType.ISSUED_FOR.value, key)}
        if reason := _source_reason(scan, ["tls"]):
            return reason
        return None if names & scan.tls_hosts else NotComparable.NOT_CHECKED
    if kind == AssetType.TECHNOLOGY.value:
        names = {v for _, v in other.hosts_of(RelationType.RUNS.value, key)}
        if reason := _source_reason(scan, ["tech"]):
            return reason
        checked = scan.web_hosts | scan.internetdb_addresses
        return None if names & checked else NotComparable.NOT_CHECKED
    return _source_reason(scan, _PRODUCERS.get(kind, ()))


# Drops archive noise from the names all sources report (name_noise.py).
_NAME_FILTER = "subdomain_dns"


def _filtered_reason(scan: ScanData, key: AssetKey, other: ScanData) -> NotComparable | None:
    """
    `scan` saw the name but dropped it as noise. With the same filtering in both scans that
    is a real difference; when the filtering changed (or a scan did not record its version)
    the name did not disappear from the target, the method did.
    """
    kind, value = key
    if kind != AssetType.SUBDOMAIN.value or value not in scan.discarded_names():
        return None
    mine, theirs = scan.facts_version(_NAME_FILTER), other.facts_version(_NAME_FILTER)
    if mine is None or theirs is None:
        return NotComparable.METHOD_UNKNOWN
    return NotComparable.METHOD_CHANGED if mine != theirs else None


def _subdomain_reason(scan: ScanData, attributes: Mapping[str, Any]) -> NotComparable | None:
    if reason := _source_reason(scan, ["subdomain_dns"]):
        return reason
    if scan.subdomain_cut():
        return NotComparable.LIMIT
    sources = [s for s in attributes.get("sources") or [] if isinstance(s, str)]
    # Found by passive sources: the scan would have it if one of them answered in full.
    return _source_reason(scan, sources) if sources else None


# Findings


def _index(findings: Iterable[ScanFinding]) -> dict[FindingKey, ScanFinding]:
    index: dict[FindingKey, ScanFinding] = {}
    for finding in findings:
        for key in finding.affected:
            index.setdefault((finding.rule_id, key), finding)
    return index


def _outcomes(scan: ScanData, rules: Sequence[Rule]) -> dict[str, bool | None]:
    return {rule.id: rule.condition.evaluate(scan.rule_facts) for rule in rules}


def _finding_reason(
    scan: ScanData,
    other: ScanData,
    finding: ScanFinding,
    key: AssetKey,
    outcome: bool | None,
    known_rule: bool,
) -> NotComparable | None:
    """Why `scan` saying nothing about `finding` (seen in `other`) may mean nothing."""
    if finding.category in scan.incomplete:
        return NotComparable.SOURCE_FAILED
    if known_rule and outcome is None:
        if finding.rule_id in tier2_rule_ids() and _without_tier2(scan):
            return NotComparable.TIER_CHANGED
        return NotComparable.DATA_MISSING
    if key == scan.subject(finding.category):
        return None
    if key not in scan.assets:
        return _unseen_reason(scan, key, other)
    checked = _CHECKED_BY.get(finding.category)
    host_level = key[0] in (*_HOSTS, AssetType.IP.value)
    if checked is not None and host_level and key[1] not in getattr(scan, checked):
        return NotComparable.NOT_CHECKED
    return None


def _finding_diffs(
    head: ScanData,
    base: ScanData,
    head_findings: Sequence[ScanFinding],
    base_findings: Sequence[ScanFinding],
    rules: Sequence[Rule],
    head_evaluated: Sequence[ScanFinding],
    base_evaluated: Sequence[ScanFinding],
    mode: DiffMode,
    method_changed: set[str],
    method_unknown: set[str],
) -> list[FindingDiff]:
    after, before = _index(head_findings), _index(base_findings)
    known = {rule.id for rule in rules}
    head_outcome, base_outcome = _outcomes(head, rules), _outcomes(base, rules)
    stored_mode = mode is DiffMode.STORED
    base_today, head_today = set(_index(base_evaluated)), set(_index(head_evaluated))

    @dataclass(frozen=True)
    class Group:
        rule_id: str
        change: Change
        reason: NotComparable | None
        note: FindingNote | None
        before_severity: Severity | None

    grouped: dict[Group, list[AssetKey]] = defaultdict(list)
    gone: dict[Group, list[AssetKey]] = defaultdict(list)
    sample: dict[str, ScanFinding] = {}

    def note_for(finding: ScanFinding, rule_note: FindingNote | None) -> FindingNote | None:
        if rule_note is not None:
            return rule_note
        if finding.category in method_changed:
            return FindingNote.METHOD_CHANGED
        return FindingNote.METHOD_UNKNOWN if finding.category in method_unknown else None

    for fkey, finding in after.items():
        rule_id, key = fkey
        sample.setdefault(rule_id, finding)
        if fkey in before:
            old = before[fkey]
            if old.severity != finding.severity:
                group = Group(
                    rule_id, Change.SEVERITY_CHANGED, None, FindingNote.RULE_UPDATED, old.severity
                )
            else:
                group = Group(rule_id, Change.PERSISTING, None, None, None)
            grouped[group].append(key)
            continue
        reason = _finding_reason(
            base, head, finding, key, base_outcome.get(rule_id), rule_id in known
        )
        rule_note = FindingNote.NEW_RULE if stored_mode and fkey in base_today else None
        grouped[Group(rule_id, Change.NEW, reason, note_for(finding, rule_note), None)].append(key)

    for fkey, finding in before.items():
        if fkey in after:
            continue
        rule_id, key = fkey
        sample.setdefault(rule_id, finding)
        reason = _finding_reason(
            head, base, finding, key, head_outcome.get(rule_id), rule_id in known
        )
        rule_note = FindingNote.RULE_UPDATED if stored_mode and fkey in head_today else None
        group = Group(rule_id, Change.RESOLVED, reason, note_for(finding, rule_note), None)
        if reason is None and key not in head.assets:
            gone[group].append(key)
        else:
            grouped[group].append(key)

    diffs = []
    for group in grouped.keys() | gone.keys():
        finding = sample[group.rule_id]
        diffs.append(
            FindingDiff(
                rule_id=group.rule_id,
                category=finding.category,
                severity=finding.severity,
                confidence=finding.confidence,
                title_tr=finding.title_tr,
                title_en=finding.title_en,
                change=group.change,
                comparable=group.reason is None,
                reason=group.reason,
                note=group.note,
                before_severity=group.before_severity,
                assets=_refs(grouped.get(group, [])),
                assets_gone=_refs(gone.get(group, [])),
            )
        )
    diffs.sort(
        key=lambda d: (
            not d.comparable,
            _FINDING_ORDER[d.change],
            -_SEVERITY_RANK[d.severity],
            d.rule_id,
        )
    )
    return diffs


def _refs(keys: Iterable[AssetKey]) -> list[AssetRefOut]:
    return [AssetRefOut(type=t, value=v) for t, v in sorted(keys)]


def _same_findings(evaluated: Sequence[ScanFinding], stored: Sequence[ScanFinding]) -> bool:
    return {f.rule_id for f in evaluated} == {f.rule_id for f in stored}


def _matching(
    mode: DiffMode, head: Sequence[ScanFinding], base: Sequence[ScanFinding]
) -> FindingMatching:
    if mode is DiffMode.CURRENT_RULES:
        return FindingMatching.RULES
    flags = {f.by_name for f in (*head, *base)}
    if flags == {True}:
        return FindingMatching.NAMES
    return FindingMatching.MIXED if True in flags else FindingMatching.STORED_IDS


# Grades and scope


def _coverage(grade: CategoryGrade) -> list[CoverageOut]:
    return [CoverageOut.model_validate(c) for c in grade.coverage]


def _grade_diffs(
    head: ScanData,
    base: ScanData,
    head_grades: Sequence[CategoryGrade],
    base_grades: Sequence[CategoryGrade],
    method_changed: set[str],
) -> list[GradeDiff]:
    before = {g.category: g for g in base_grades}
    # A collector one of the scans did not have yet.
    differing = head.statuses.keys() ^ base.statuses.keys()
    missing = _categories(head, differing)
    # Only the Tier 2 collectors differ, because one scan ran without Tier 2.
    tier_missing: set[str] = set()
    if differing <= TIER2_COLLECTORS and (_without_tier2(head) != _without_tier2(base)):
        tier_missing = missing
    diffs = []
    for after in head_grades:
        old = before.get(after.category)
        reason: NotComparable | None = None
        if old is None or after.category in missing:
            reason = NotComparable.SOURCE_MISSING
            if after.category in tier_missing:
                reason = NotComparable.TIER_CHANGED
        elif after.category in base.incomplete or after.category in head.incomplete:
            reason = NotComparable.SOURCE_FAILED
        elif _coverage(old) != _coverage(after):
            reason = NotComparable.LIMIT
        elif after.category in method_changed:
            reason = NotComparable.DATA_MISSING
        diffs.append(
            GradeDiff(
                category=after.category,
                before=old.grade if old else None,
                after=after.grade,
                before_reason=old.reason if old else None,
                after_reason=after.reason,
                comparable=reason is None,
                reason=reason,
            )
        )
    return diffs


def _categories(scan: ScanData, collectors: Iterable[str]) -> set[str]:
    return {scan.categories.get(name, name) for name in collectors}


def _method_unknown(head: ScanData, base: ScanData) -> list[str]:
    return sorted(
        name
        for name in head.statuses.keys() & base.statuses.keys()
        if head.facts_version(name) is None or base.facts_version(name) is None
    )


def _method_changed(head: ScanData, base: ScanData) -> list[str]:
    return sorted(
        name
        for name in head.statuses.keys() & base.statuses.keys()
        if (a := head.facts_version(name)) is not None
        and (b := base.facts_version(name)) is not None
        and a != b
    )


def _scope(
    head: ScanData,
    base: ScanData,
    head_grades: Sequence[CategoryGrade],
    base_grades: Sequence[CategoryGrade],
    collectors: Sequence[BaseCollector],
    method_changed: list[str],
) -> ScopeDiff:
    head_limits = recorded_limits(head.facts, head.statuses)
    base_limits = recorded_limits(base.facts, base.statuses)
    limits = [
        LimitDiff(setting=name, base=base_limits.get(name), head=used)
        for name, used in head_limits.items()
        if used != base_limits.get(name)
    ]
    head_tier, base_tier = head.investigation.allowed_tier, base.investigation.allowed_tier
    if head_tier != base_tier:
        limits.append(LimitDiff(setting="ALLOWED_TIER", base=base_tier, head=head_tier))
    before = {g.category: _coverage(g) for g in base_grades}
    coverage = [
        CoverageDiff(category=g.category, base=before.get(g.category, []), head=_coverage(g))
        for g in head_grades
        if _coverage(g) != before.get(g.category, [])
    ]
    tiers = {c.name: c.tier for c in collectors}
    names = sorted(head.statuses.keys() | base.statuses.keys())
    sources = []
    for name in names:
        a, b = head.source_state(name), base.source_state(name)
        unavailable = {SourceState.SKIPPED, SourceState.ABSENT}
        if a != b and not (a in unavailable and b in unavailable):
            sources.append(
                SourceDiff(
                    collector=name,
                    tier=tiers.get(name),
                    category=head.categories.get(name, name),
                    base=b,
                    head=a,
                )
            )
    method_known = not _method_unknown(head, base)
    return ScopeDiff(
        differs=bool(limits or coverage or sources or method_changed or not method_known),
        limits=limits,
        coverage=coverage,
        sources=sources,
        method_known=method_known,
        method_changed=method_changed,
    )


def _counts(
    assets: Sequence[AssetDiff], findings: Sequence[FindingDiff], grades: Sequence[GradeDiff]
) -> DiffCounts:
    def by_type(change: Change) -> dict[str, int]:
        return dict(Counter(a.type for a in assets if a.change is change and a.comparable))

    # A finding is one rule, as stored; hosts it gains or loses are counted apart.
    in_head = {d.rule_id for d in findings if d.change is not Change.RESOLVED}
    in_base = {d.rule_id for d in findings if d.change is not Change.NEW}
    new: dict[str, Severity] = {}
    resolved: set[str] = set()
    changed: set[str] = set()
    unsure: set[str] = set()
    added = removed = 0
    for item in findings:
        if not item.comparable:
            unsure.add(item.rule_id)
        elif item.change is Change.NEW:
            if item.rule_id in in_base:
                added += len(item.assets)
            else:
                new[item.rule_id] = item.severity
        elif item.change is Change.RESOLVED:
            if item.rule_id in in_head:
                removed += len(item.assets) + len(item.assets_gone)
            else:
                resolved.add(item.rule_id)
        elif item.change is Change.SEVERITY_CHANGED:
            changed.add(item.rule_id)
    return DiffCounts(
        assets_new=by_type(Change.NEW),
        assets_gone=by_type(Change.GONE),
        assets_changed=by_type(Change.CHANGED),
        assets_not_comparable=sum(not a.comparable for a in assets),
        findings_new=SeverityCounts(**Counter(severity.value for severity in new.values())),
        findings_resolved=len(resolved),
        findings_persisting=len(in_head & in_base),
        findings_severity_changed=len(changed),
        findings_not_comparable=len(unsure - new.keys() - resolved),
        finding_assets_added=added,
        finding_assets_removed=removed,
        grades_changed=sum(g.comparable and g.before != g.after for g in grades),
    )
