"""The printable report built from an in-memory scan: sections, languages, no secrets."""

import json

from app.models.enums import Severity
from app.services.diff import diff_scans
from app.services.report import build_report
from app.services.scan_data import ScanFinding
from tests.scans import COLLECTORS, DOMAIN, RULES, Assets, raw, scan, state, statuses

SECRETS = ("SECRET-COOKIE", "SECRET-BODY", "SECRET-REPLY", "SECRET-HEADER")


def sample_assets() -> Assets:
    assets = Assets()
    www = assets.sub(
        "www",
        "192.0.2.1",
        confidence="high",
        http={"status": 200},
        technologies=[{"name": "nginx", "version": "1.25.3", "category": "Web server"}],
    )
    assets.sub("archive", confidence="low", sources=("wayback",))
    assets.sub("dev", "192.0.2.2", confidence="medium")
    cert = assets.add(
        "cert",
        "ab" * 32,
        subject_cn="www.example.com",
        issuer_org="Example CA",
        not_after="2027-03-01T00:00:00+00:00",
    )
    assets.link("issued_for", www, cert)
    assets.add("ip", "192.0.2.1", internetdb={"ports": [443, 80], "cves": ["CVE-2024-0001"]})
    return assets


def leaky(rule_id: str = "WEB-901") -> ScanFinding:
    rule = next(r for r in RULES if r.id == rule_id)
    return ScanFinding(
        rule.id,
        rule.category,
        rule.severity,
        rule.confidence,
        rule.title_tr,
        rule.title_en,
        (("subdomain", f"www.{DOMAIN}"),),
        evidence={
            "web.missing_csp.count": 1,
            "web.missing_csp.names": [{"host": f"www.{DOMAIN}"}],
            "web.insecure_cookies.names": [
                {"host": f"www.{DOMAIN}", "name": "sid", "value": "SECRET-COOKIE", "secure": False}
            ],
            "web.body": "<html>SECRET-BODY</html>",
            "domain.response": {"entities": "SECRET-REPLY"},
            "web.page": {"headers": {"set-cookie": "SECRET-HEADER"}, "status": 200},
        },
        explanation_tr=rule.why_it_matters_tr,
        explanation_en=rule.why_it_matters_en,
        remediation_tr=rule.remediation_tr,
        remediation_en=rule.remediation_en,
    )


def test_report_sections() -> None:
    data = scan(
        facts=raw(csp=[f"www.{DOMAIN}"], spf=False, caa=False),
        assets=sample_assets(),
        status=statuses(otx=state("done", warnings=["rate_limited"])),
    )
    report = build_report(data, RULES, COLLECTORS)

    assert report.investigation.domain == DOMAIN
    assert report.version
    assert report.scope.allowed_tier == 1
    assert {lim.setting: lim.value for lim in report.scope.limits} == {
        "HTTP_HOST_LIMIT": 100,
        "SUBDOMAIN_MAX": 10000,
    }
    # One card per rule, most severe first, with its references.
    assert [f.rule_id for f in report.findings] == ["EMAIL-901", "DNS-901", "WEB-901"]
    assert report.findings[0].references == ["https://www.rfc-editor.org/rfc/rfc7208"]
    assert [a.value for a in report.findings[2].affected] == [f"www.{DOMAIN}"]
    assert report.finding_counts.high == 1 and report.finding_counts.low == 2
    assert {g.category for g in report.grades} >= {"email", "dns", "web"}
    assert report.changes is None

    executive = report.executive
    assert executive.top_rule_ids == ["EMAIL-901", "DNS-901", "WEB-901"]
    assert 3 <= len(executive.sentences_tr) <= 4
    assert len(executive.sentences_tr) == len(executive.sentences_en)
    assert DOMAIN in executive.sentences_tr[0] and DOMAIN in executive.sentences_en[0]
    assert "3 bulgu" in executive.sentences_tr[0] and "1 tanesi" in executive.sentences_tr[0]
    assert "found 3 issues, 1 of them" in executive.sentences_en[0]
    assert "Öncelikli konu: SPF yok. Sahte e-posta gönderilebilir." in executive.sentences_tr
    assert "First priority: No SPF. Mail can be spoofed." in executive.sentences_en

    appendix = report.appendix
    assert [s.name for s in appendix.subdomains] == [f"dev.{DOMAIN}", f"www.{DOMAIN}"]
    assert appendix.subdomains_low_confidence == 1
    assert appendix.subdomains[1].addresses == ["192.0.2.1"]
    assert [(c.subject_cn, c.issuer, c.hosts) for c in appendix.certificates] == [
        ("www.example.com", "Example CA", [f"www.{DOMAIN}"])
    ]
    assert [(p.ip, p.ports, p.cve_count, p.hosts) for p in appendix.ports] == [
        ("192.0.2.1", [80, 443], 1, [f"www.{DOMAIN}"])
    ]
    assert [(t.name, t.version, t.hosts) for t in appendix.technologies] == [
        ("nginx", "1.25.3", [f"www.{DOMAIN}"])
    ]
    assert appendix.email is not None
    assert appendix.email.dmarc_policy == "reject"
    assert appendix.email.dkim_selectors == ["s1"]

    sources = {s.collector: s for s in report.sources}
    assert sources["rdap"].tier == 0 and sources["http"].tier == 1
    assert (sources["otx"].state, sources["otx"].warnings) == ("partial", ["rate_limited"])


def test_report_without_findings() -> None:
    report = build_report(scan(facts=raw()), RULES, COLLECTORS)
    assert report.findings == []
    assert report.executive.top_rule_ids == []
    assert "bir sorun tespit edilmedi" in report.executive.sentences_tr[0]
    assert report.executive.sentences_en[0].endswith("found no issues.")


def test_report_never_carries_cookie_values_or_raw_replies() -> None:
    data = scan(facts=raw(), stored=[leaky()])
    report = build_report(data, RULES, COLLECTORS)
    text = json.dumps(report.model_dump(mode="json"))
    assert not [secret for secret in SECRETS if secret in text]
    evidence = {e.key: e.value for e in report.findings[0].evidence}
    assert evidence["web.missing_csp.count"] == "1"
    # The cookie's name and flags stay; its value does not.
    assert "sid" in evidence["web.insecure_cookies.names"]
    assert "web.body" not in evidence and "domain.response" not in evidence
    assert evidence["web.page"] == "status: 200"


def test_report_long_evidence_is_shortened() -> None:
    rule = RULES[0]
    names = [{"host": f"h{n}.{DOMAIN}"} for n in range(40)]
    finding = ScanFinding(
        rule.id,
        rule.category,
        Severity.LOW,
        rule.confidence,
        rule.title_tr,
        rule.title_en,
        (("domain", DOMAIN),),
        evidence={"web.missing_csp.names": names, "note": "x" * 500},
    )
    report = build_report(scan(facts=raw(), stored=[finding]), RULES, COLLECTORS)
    evidence = {e.key: e.value for e in report.findings[0].evidence}
    assert evidence["web.missing_csp.names"].endswith("… +35")
    assert len(evidence["note"]) == 200


def test_report_changes_since_the_previous_scan() -> None:
    before, after = Assets(), Assets()
    after.sub("new")
    head = scan(facts=raw(spf=False), assets=after)
    base = scan(facts=raw(), assets=before, age_days=3)
    diff = diff_scans(head, base, RULES, COLLECTORS)

    report = build_report(head, RULES, COLLECTORS, diff)
    assert report.changes is not None
    assert report.changes.base.id == base.investigation.id
    assert report.changes.summary.text_tr.startswith("1 yeni alt alan adı, 1 yeni bulgu (1 yüksek)")
    assert [f.rule_id for f in report.changes.findings] == ["EMAIL-901"]
    assert [a.value for a in report.changes.assets] == [f"new.{DOMAIN}"]
    # Same limits and sources: an unknown computation method alone is not a scope difference.
    assert not (diff.scope.limits or diff.scope.coverage or diff.scope.sources)
    assert report.changes.scope_differs is False
    assert report.changes.method_known is diff.scope.method_known
