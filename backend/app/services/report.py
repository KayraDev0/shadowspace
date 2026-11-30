"""The printable report: stored findings and grades, plain-language summary, appendices.

Cookie values and raw replies are never included; evidence is shortened (`_safe`).
"""

from collections import defaultdict
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from app import __version__
from app.analyzers.grading import CategoryGrade, Grade
from app.analyzers.risk_engine import Rule
from app.collectors.base import BaseCollector
from app.models import Tier2Audit
from app.models.enums import AssetType, Confidence, RelationType, Severity, Tier2Outcome
from app.schemas.api import CategoryGradeOut, InvestigationSummary, SeverityCounts
from app.schemas.diff import Change, DiffOut
from app.schemas.report import (
    Appendix,
    AssetRef,
    CertificateRow,
    EmailRecords,
    EvidenceItem,
    ExecutiveSummary,
    PortRow,
    ReportChanges,
    ReportFinding,
    ReportLimit,
    ReportOut,
    ReportScope,
    SourceRow,
    SubdomainRow,
    TechnologyRow,
)
from app.schemas.verification import Tier2AuditOut
from app.services.diff_summary import CATEGORY
from app.services.registry import for_tier
from app.services.scan_data import ScanData, ScanFinding
from app.services.scan_limits import recorded_limits
from app.services.scan_state import scan_grades, warning_codes

SUBDOMAIN_ROWS = 500
_CHANGED_FINDINGS = 10
_CHANGED_ASSETS = 15
_EVIDENCE_ITEMS = 6
_LIST_ITEMS = 5
_TEXT = 200
_SEVERITY_RANK = {s: i for i, s in enumerate(Severity)}
_GRADE_RANK = {g: i for i, g in enumerate(Grade)}  # A (0) .. F (4)
# Never printed, wherever they appear in evidence.
_SENSITIVE_KEYS = frozenset(
    {"response", "body", "html", "content", "raw", "set-cookie", "cookie", "headers"}
)


def build_report(
    scan: ScanData,
    rules: Sequence[Rule],
    collectors: Sequence[BaseCollector],
    diff: DiffOut | None = None,
    tier2: Tier2Audit | None = None,
) -> ReportOut:
    collectors = for_tier(list(collectors), scan.investigation.allowed_tier)
    by_id = {rule.id: rule for rule in rules}
    grades = scan_grades(scan.stored, scan.facts, scan.statuses, collectors)
    findings = _findings(scan.stored, by_id)
    counts = SeverityCounts()
    for finding in findings:
        setattr(counts, finding.severity.value, getattr(counts, finding.severity.value) + 1)
    limits = recorded_limits(scan.facts, scan.statuses)
    return ReportOut(
        investigation=InvestigationSummary.model_validate(scan.investigation),
        version=__version__,
        generated_at=datetime.now(UTC),
        finding_counts=counts,
        scope=ReportScope(
            allowed_tier=scan.investigation.allowed_tier,
            limits=[ReportLimit(setting=k, value=v) for k, v in limits.items()],
            tier2=Tier2AuditOut.model_validate(tier2) if tier2 is not None else None,
        ),
        grades=[CategoryGradeOut.model_validate(g) for g in grades],
        executive=_executive(scan, findings, grades, active=_tier2_ran(tier2)),
        changes=_changes(diff),
        findings=findings,
        appendix=_appendix(scan),
        sources=_sources(scan, collectors),
    )


# Findings


def _findings(stored: Sequence[ScanFinding], rules: Mapping[str, Rule]) -> list[ReportFinding]:
    grouped: dict[str, list[ScanFinding]] = defaultdict(list)
    for finding in stored:
        grouped[finding.rule_id].append(finding)
    result = []
    for rule_id, items in grouped.items():
        first = items[0]
        affected = dict.fromkeys(key for item in items for key in item.affected)
        rule = rules.get(rule_id)
        result.append(
            ReportFinding(
                rule_id=rule_id,
                category=first.category,
                severity=first.severity,
                confidence=first.confidence,
                title_tr=first.title_tr,
                title_en=first.title_en,
                why_it_matters_tr=first.explanation_tr,
                why_it_matters_en=first.explanation_en,
                remediation_tr=first.remediation_tr,
                remediation_en=first.remediation_en,
                references=list(rule.references) if rule else [],
                affected=[AssetRef(type=t, value=v) for t, v in affected],
                evidence=_evidence(first.evidence),
                matched_by_name=any(item.by_name for item in items),
            )
        )
    result.sort(key=lambda f: (-_SEVERITY_RANK[f.severity], -len(f.affected), f.rule_id))
    return result


def _evidence(evidence: Mapping[str, Any]) -> list[EvidenceItem]:
    items = []
    for key, value in evidence.items():
        if _sensitive(key):
            continue
        rendered = _render(_safe(value, key))
        if rendered:
            items.append(EvidenceItem(key=key, value=rendered))
        if len(items) == _EVIDENCE_ITEMS:
            break
    return items


def _sensitive(key: str) -> bool:
    return key.rsplit(".", 1)[-1].lower() in _SENSITIVE_KEYS


def _safe(value: Any, path: str) -> Any:
    """Drops raw replies and anything that could hold a cookie value."""
    cookies = "cookie" in path.lower()
    if isinstance(value, Mapping):
        return {
            str(k): _safe(v, f"{path}.{k}")
            for k, v in value.items()
            if not _sensitive(str(k)) and not (cookies and str(k).lower() == "value")
        }
    if isinstance(value, list):
        return [_safe(v, path) for v in value[:_LIST_ITEMS]] + (
            [f"… +{len(value) - _LIST_ITEMS}"] if len(value) > _LIST_ITEMS else []
        )
    return value


def _render(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, Mapping):
        text = ", ".join(f"{k}: {_render(v)}" for k, v in value.items() if v not in (None, []))
    elif isinstance(value, list):
        text = "; ".join(_render(v) for v in value)
    else:
        text = str(value)
    return text if len(text) <= _TEXT else text[: _TEXT - 1] + "…"


# Executive summary


def _label(lang: str, category: str) -> str:
    return CATEGORY[lang].get(category, category)


def _first_sentence(text: str) -> str:
    end = text.find(". ")
    return text if end == -1 else text[: end + 1]


def _tier2_ran(audit: Tier2Audit | None) -> bool:
    """Tier 2 queries were sent: a denied or never started Tier 2 leaves a Tier 1 scan."""
    return audit is not None and audit.outcome in {Tier2Outcome.COMPLETED, Tier2Outcome.STOPPED}


def _executive(
    scan: ScanData,
    findings: Sequence[ReportFinding],
    grades: Sequence[CategoryGrade],
    active: bool = False,
) -> ExecutiveSummary:
    top = [f for f in findings if f.severity is not Severity.INFO][:3] or list(findings[:3])
    serious = sum(f.severity in {Severity.HIGH, Severity.CRITICAL} for f in findings)
    date = scan.investigation.created_at.strftime("%d.%m.%Y")
    domain = scan.domain
    tr: list[str] = []
    en: list[str] = []
    kind_tr = "aktif keşif (Tier 2) içeren" if active else "pasif ve hafif temaslı"
    kind_en = "A scan with active discovery (Tier 2)" if active else "A passive, light-touch scan"

    if findings:
        tr.append(
            f"{domain} için {date} tarihinde yapılan {kind_tr} taramada "
            f"{len(findings)} bulgu tespit edildi; bunların {serious} tanesi yüksek veya kritik "
            "önem taşıyor."
        )
        en.append(
            f"{kind_en} of {domain} on {date} found {len(findings)} "
            f"issue{'s' * (len(findings) != 1)}, {serious} of them high or critical."
        )
    else:
        tr.append(
            f"{domain} için {date} tarihinde yapılan {kind_tr} taramada bir sorun tespit edilmedi."
        )
        en.append(f"{kind_en} of {domain} on {date} found no issues.")

    graded = [(g.grade, g.category) for g in grades if g.grade is not None]
    if graded:
        worst = max(graded, key=lambda g: (_GRADE_RANK[g[0]], g[1]))
        best = min(graded, key=lambda g: (_GRADE_RANK[g[0]], g[1]))
        if worst[0] == best[0]:
            tr.append(f"Değerlendirilen tüm alanların notu {worst[0]}.")
            en.append(f"Every assessed area is graded {worst[0]}.")
        else:
            tr.append(
                f"En zayıf alan {_label('tr', worst[1])} ({worst[0]}), en güçlü alan "
                f"{_label('tr', best[1])} ({best[0]})."
            )
            en.append(
                f"The weakest area is {_label('en', worst[1])} ({worst[0]}), the "
                f"strongest {_label('en', best[1])} ({best[0]})."
            )

    if top:
        first = top[0]
        tr.append(f"Öncelikli konu: {first.title_tr}. {_first_sentence(first.why_it_matters_tr)}")
        en.append(f"First priority: {first.title_en}. {_first_sentence(first.why_it_matters_en)}")
    if len(top) > 1:
        rest_tr = " ve ".join(f"“{f.title_tr}”" for f in top[1:])
        rest_en = " and ".join(f"“{f.title_en}”" for f in top[1:])
        tr.append(f"Ardından {rest_tr} konularına bakılmalı.")
        en.append(f"Next, look at {rest_en}.")
    return ExecutiveSummary(sentences_tr=tr, sentences_en=en, top_rule_ids=[f.rule_id for f in top])


# Changes


def _changes(diff: DiffOut | None) -> ReportChanges | None:
    if diff is None:
        return None
    findings = [
        f
        for f in diff.findings
        if f.comparable and f.change in {Change.NEW, Change.RESOLVED, Change.SEVERITY_CHANGED}
    ][:_CHANGED_FINDINGS]
    assets = [a for a in diff.assets if a.comparable][:_CHANGED_ASSETS]
    return ReportChanges(
        base=diff.base,
        summary=diff.summary,
        # Limits, coverage or sources only: an unknown method has its own flag and sentence.
        scope_differs=bool(diff.scope.limits or diff.scope.coverage or diff.scope.sources),
        method_known=diff.scope.method_known,
        findings=findings,
        assets=assets,
    )


# Appendices


def _of(scan: ScanData, kind: AssetType) -> list[tuple[str, dict[str, Any]]]:
    return sorted((v, a) for (t, v), a in scan.assets.items() if t == kind.value)


def _appendix(scan: ScanData) -> Appendix:
    names = _of(scan, AssetType.SUBDOMAIN)
    shown = [
        (name, attrs)
        for name, attrs in names
        if attrs.get("confidence", Confidence.HIGH.value) != Confidence.LOW.value
    ]
    rows = [
        SubdomainRow(
            name=name,
            confidence=Confidence(attrs.get("confidence", Confidence.HIGH.value)),
            status=attrs.get("status"),
            addresses=sorted(
                v
                for t, v in scan.targets_of(
                    RelationType.RESOLVES_TO.value, (AssetType.SUBDOMAIN.value, name)
                )
                if t == AssetType.IP.value
            ),
            http_status=(attrs.get("http") or {}).get("status"),
        )
        for name, attrs in shown[:SUBDOMAIN_ROWS]
    ]
    return Appendix(
        subdomains=rows,
        subdomains_total=len(shown),
        subdomains_truncated=len(shown) > SUBDOMAIN_ROWS,
        subdomains_low_confidence=len(names) - len(shown),
        certificates=_certificates(scan),
        ports=_ports(scan),
        technologies=_technologies(scan),
        email=_email(scan.raw.get("email")),
    )


def _certificates(scan: ScanData) -> list[CertificateRow]:
    rows = []
    for sha256, attrs in _of(scan, AssetType.CERT):
        hosts = scan.hosts_of(RelationType.ISSUED_FOR.value, (AssetType.CERT.value, sha256))
        rows.append(
            CertificateRow(
                sha256=sha256,
                subject_cn=attrs.get("subject_cn"),
                issuer=attrs.get("issuer_org") or attrs.get("issuer_cn"),
                not_after=attrs.get("not_after"),
                hosts=sorted(v for _, v in hosts),
            )
        )
    return rows


def _ports(scan: ScanData) -> list[PortRow]:
    rows = []
    for ip, attrs in _of(scan, AssetType.IP):
        internetdb = attrs.get("internetdb") or {}
        ports = sorted(p for p in internetdb.get("ports") or [] if isinstance(p, int))
        if not ports:
            continue
        hosts = scan.hosts_of(RelationType.RESOLVES_TO.value, (AssetType.IP.value, ip))
        rows.append(
            PortRow(
                ip=ip,
                ports=ports,
                cve_count=int(internetdb.get("cve_count") or len(internetdb.get("cves") or [])),
                hosts=sorted(v for _, v in hosts),
            )
        )
    return rows


def _technologies(scan: ScanData) -> list[TechnologyRow]:
    found: dict[tuple[str, str | None], dict[str, Any]] = {}
    for (kind, value), attrs in scan.assets.items():
        if kind not in (AssetType.DOMAIN.value, AssetType.SUBDOMAIN.value):
            continue
        for tech in attrs.get("technologies") or []:
            if not isinstance(tech, Mapping) or not tech.get("name"):
                continue
            entry = found.setdefault(
                (str(tech["name"]), tech.get("version") or None),
                {"category": tech.get("category"), "hosts": set()},
            )
            entry["hosts"].add(value)
    # Products seen only on an address (InternetDB).
    named = {name for name, _ in found}
    for name, attrs in _of(scan, AssetType.TECHNOLOGY):
        if name in named:
            continue
        hosts = scan.hosts_of(RelationType.RUNS.value, (AssetType.TECHNOLOGY.value, name))
        found[(name, None)] = {"category": attrs.get("category"), "hosts": {v for _, v in hosts}}
    return [
        TechnologyRow(name=name, version=version, category=e["category"], hosts=sorted(e["hosts"]))
        for (name, version), e in sorted(found.items(), key=lambda i: (i[0][0], i[0][1] or ""))
    ]


def _strings(value: Any) -> list[str]:
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def _email(facts: Any) -> EmailRecords | None:
    if not isinstance(facts, Mapping):
        return None
    mx = facts.get("mx") or {}
    spf = facts.get("spf") or {}
    dmarc = facts.get("dmarc") or {}
    dkim = facts.get("dkim") or {}
    hosts = [
        h if isinstance(h, str) else str(h.get("host", ""))
        for h in mx.get("hosts") or []
        if isinstance(h, str | Mapping)
    ]
    selectors = [
        str(s.get("selector"))
        for s in dkim.get("selectors") or []
        if isinstance(s, Mapping) and not s.get("revoked")
    ]
    return EmailRecords(
        mx=[h for h in hosts if h],
        null_mx=mx.get("null_mx"),
        spf=_strings(spf.get("records")),
        dmarc=_strings(dmarc.get("records")),
        dmarc_policy=dmarc.get("policy"),
        dkim_selectors=selectors,
        dkim_checked=len(dkim.get("checked") or []),
        mta_sts=(facts.get("mta_sts") or {}).get("present"),
        tls_rpt=(facts.get("tls_rpt") or {}).get("present"),
    )


# Methodology


def _sources(scan: ScanData, collectors: Sequence[BaseCollector]) -> list[SourceRow]:
    return [
        SourceRow(
            collector=c.name,
            tier=c.tier,
            category=c.grade_category,
            state=scan.source_state(c.name),
            warnings=sorted(warning_codes(scan.statuses.get(c.name) or {})),
        )
        for c in collectors
    ]
