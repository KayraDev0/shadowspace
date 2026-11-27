"""In-memory scans of example.com for the diff and report tests (no database)."""

import uuid
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any

from app.analyzers.risk_engine import Rule
from app.models import Investigation
from app.models.enums import Confidence, InvestigationStatus, Severity
from app.services.registry import build_collectors
from app.services.scan_data import AssetKey, ScanData, ScanFinding
from app.services.scan_state import graded_facts, rule_facts

DOMAIN = "example.com"
COLLECTORS = build_collectors()
START = datetime(2026, 11, 1, 12, 0, tzinfo=UTC)

RULES = [
    Rule.model_validate(entry)
    for entry in [
        {
            "id": "WEB-901",
            "category": "web",
            "title_tr": "CSP yok",
            "title_en": "No CSP",
            "severity": "low",
            "confidence": "high",
            "affects": {"field": "web.missing_csp.names"},
            "condition": {"field": "web.missing_csp.count", "op": "gt", "value": 0},
            "evidence": ["web.missing_csp.names"],
            "why_it_matters_tr": "Betik enjeksiyonu kolaylaşır. İkinci cümle.",
            "why_it_matters_en": "Script injection is easier. Second sentence.",
            "remediation_tr": "CSP ekleyin.",
            "remediation_en": "Add a CSP.",
        },
        {
            "id": "DNS-901",
            "category": "dns",
            "title_tr": "CAA yok",
            "title_en": "No CAA",
            "severity": "low",
            "confidence": "high",
            "affects": "subject",
            "condition": {"field": "dns.caa.present", "op": "eq", "value": False},
            "why_it_matters_tr": "Herhangi bir CA sertifika verebilir.",
            "why_it_matters_en": "Any CA may issue certificates.",
            "remediation_tr": "CAA kaydı ekleyin.",
            "remediation_en": "Add a CAA record.",
        },
        {
            "id": "EMAIL-901",
            "category": "email",
            "title_tr": "SPF yok",
            "title_en": "No SPF",
            "severity": "high",
            "confidence": "high",
            "affects": "subject",
            "condition": {"field": "email.spf.present", "op": "eq", "value": False},
            "why_it_matters_tr": "Sahte e-posta gönderilebilir.",
            "why_it_matters_en": "Mail can be spoofed.",
            "remediation_tr": "SPF yayınlayın.",
            "remediation_en": "Publish SPF.",
            "references": ["https://www.rfc-editor.org/rfc/rfc7208"],
        },
    ]
]


def state(status: str = "done", version: int | None = 1, **extra: Any) -> dict[str, Any]:
    entry: dict[str, Any] = {"status": status, "tier": 1, "errors": [], "warnings": []}
    if version is not None:
        entry["facts_version"] = version
    return entry | extra


def statuses(*missing: str, version: int | None = 1, **override: dict[str, Any]) -> dict[str, Any]:
    """Every collector done, except those `missing` (absent) or overridden."""
    result = {c.name: state(version=version) for c in COLLECTORS if c.name not in missing}
    result.update(override)
    return result


def raw(
    *,
    csp: list[str] | None = None,
    web_hosts: list[str] | None = None,
    tls_hosts: list[str] | None = None,
    caa: bool = True,
    spf: bool = True,
    limited: int = 0,
    host_limit: int = 100,
) -> dict[str, Any]:
    facts: dict[str, Any] = {
        "domain": {"days_until_expiry": 300, "age_days": 4000},
        "dns": {"dnssec": {"enabled": True}, "caa": {"present": caa}},
        "email": {
            "spf": {"present": spf, "records": ["v=spf1 -all"] if spf else []},
            "dmarc": {"present": True, "records": ["v=DMARC1; p=reject"], "policy": "reject"},
            "dkim": {"found": True, "checked": ["s1"], "selectors": [{"selector": "s1"}]},
            "mx": {"hosts": ["mail.example.com"], "null_mx": False},
            "mta_sts": {"present": False},
            "tls_rpt": {"present": False},
        },
        "subdomain": {"counts": {"total": 3}, "wildcard": {"enabled": False}},
        "targets": {"limits": {"host_limit": host_limit, "subdomain_max": 10000}},
    }
    if limited:
        facts["subdomain"]["limited"] = {"selected": 3, "skipped": limited}
    if csp is not None:
        hosts = web_hosts if web_hosts is not None else csp
        facts["web"] = {
            "checked": len(hosts),
            "missing_csp": {"count": len(csp), "names": [{"host": h} for h in csp]},
            "hosts": [{"host": h, "security_headers": {"x-frame-options": "DENY"}} for h in hosts],
        }
    if tls_hosts is not None:
        facts["tls"] = {"checked": len(tls_hosts), "hosts": [{"host": h} for h in tls_hosts]}
    return facts


class Assets:
    """Assets and relations keyed by (type, value)."""

    def __init__(self) -> None:
        self.items: dict[AssetKey, dict[str, Any]] = {("domain", DOMAIN): {}}
        self.links: dict[str, set[tuple[AssetKey, AssetKey]]] = defaultdict(set)

    def sub(
        self, name: str, *ips: str, sources: tuple[str, ...] = ("crtsh",), **attrs: Any
    ) -> AssetKey:
        key = ("subdomain", f"{name}.{DOMAIN}")
        self.items[key] = {"sources": list(sources), "status": "resolved", **attrs}
        for ip in ips:
            self.items.setdefault(("ip", ip), {})
            self.links["resolves_to"].add((key, ("ip", ip)))
        return key

    def add(self, kind: str, value: str, **attrs: Any) -> AssetKey:
        self.items[(kind, value)] = attrs
        return kind, value

    def link(self, kind: str, host: AssetKey, other: AssetKey) -> None:
        self.links[kind].add((host, other))


def scan(
    *,
    facts: dict[str, Any],
    assets: Assets | None = None,
    status: dict[str, Any] | None = None,
    stored: list[ScanFinding] | None = None,
    age_days: int = 0,
) -> ScanData:
    created = START - timedelta(days=age_days)
    collector_status = status if status is not None else statuses()
    investigation = Investigation(
        id=uuid.uuid4(),
        domain=DOMAIN,
        registrable_domain=DOMAIN,
        allowed_tier=1,
        status=InvestigationStatus.DONE,
        progress=100,
        collector_status=collector_status,
        created_at=created,
        finished_at=created + timedelta(seconds=5),
    )
    items = assets or Assets()
    data = ScanData(
        investigation=investigation,
        raw=facts,
        rule_facts=rule_facts(facts),
        facts=graded_facts(facts, collector_status),
        statuses=collector_status,
        categories={c.name: c.grade_category for c in COLLECTORS},
        assets=items.items,
        links=dict(items.links),
        stored=[],
    )
    data.stored = stored if stored is not None else data.evaluate(RULES)
    return data


def stored(
    rule_id: str, *affected: AssetKey, severity: Severity | None = None, by_name: bool = False
) -> ScanFinding:
    rule = next(r for r in RULES if r.id == rule_id)
    return ScanFinding(
        rule.id,
        rule.category,
        severity or rule.severity,
        Confidence(rule.confidence),
        rule.title_tr,
        rule.title_en,
        affected or (("domain", DOMAIN),),
        by_name=by_name,
    )
