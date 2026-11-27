"""The tls, web, exposure and takeover rules."""

from typing import Any

import pytest

from app.analyzers.grading import Grade, grade_categories
from app.analyzers.risk_engine import default_rules, evaluate

# rule id -> (fact path ending in a count, severity)
CASES: dict[str, tuple[str, str]] = {
    "TLS-001": ("tls.expired", "high"),
    "TLS-002": ("tls.expiring", "medium"),
    "TLS-003": ("tls.self_signed", "medium"),
    "TLS-004": ("tls.hostname_mismatch", "medium"),
    "TLS-005": ("tls.weak_key", "medium"),
    "TLS-006": ("tls.weak_signature", "medium"),
    "TLS-007": ("tls.legacy_protocol", "medium"),
    "TLS-008": ("tls.untrusted_root", "medium"),
    "WEB-001": ("web.no_https_redirect", "medium"),
    "WEB-002": ("web.missing_hsts", "low"),
    "WEB-003": ("web.missing_csp", "low"),
    "WEB-004": ("web.missing_frame_protection", "low"),
    "WEB-005": ("web.missing_nosniff", "info"),
    "WEB-006": ("web.insecure_cookies", "low"),
    "WEB-007": ("web.version_leak", "info"),
    "WEB-008": ("web.missing_security_txt", "info"),
    "WEB-009": ("web.https_refused", "high"),
    "WEB-010": ("web.https_silent", "high"),
    "EXPOSURE-001": ("internetdb.risky_ports", "high"),
    "EXPOSURE-002": ("internetdb.cves", "medium"),
    "EXPOSURE-003": ("asn.exposed_origin", "info"),
    "EXPOSURE-004": ("internetdb.eol", "medium"),
    "TAKEOVER-001": ("takeover.claimable", "critical"),
    "TAKEOVER-002": ("takeover.dangling", "high"),
    "TAKEOVER-003": ("takeover.fingerprint", "medium"),
}


def facts(path: str, count: int | None) -> dict[str, Any]:
    namespace, key = path.split(".")
    names = [{"host": f"h{i}.example.com"} for i in range(count or 0)]
    return {namespace: {key: {"count": count, "names": names}}}


def test_every_rule_of_these_categories_is_covered() -> None:
    categories = {"tls", "web", "exposure", "takeover"}
    assert {r.id for r in default_rules() if r.category in categories} == set(CASES)


@pytest.mark.parametrize("rule_id", CASES)
def test_one_finding_lists_every_host(rule_id: str) -> None:
    path, severity = CASES[rule_id]
    (match,) = evaluate(facts(path, 7))
    assert (match.rule.id, match.rule.severity) == (rule_id, severity)
    assert len(match.evidence[f"{path}.names"]) == 7


@pytest.mark.parametrize("rule_id", CASES)
@pytest.mark.parametrize("count", [0, None])
def test_rule_stays_silent(rule_id: str, count: int | None) -> None:
    assert evaluate(facts(CASES[rule_id][0], count)) == []


def test_unverified_cves_say_so() -> None:
    (rule,) = (r for r in default_rules() if r.id == "EXPOSURE-002")
    assert rule.confidence == "low"
    assert "doğrulanmamış" in rule.title_tr and "unverified" in rule.title_en


def test_takeover_findings_are_called_candidates() -> None:
    for rule in default_rules():
        if rule.category == "takeover":
            assert "aday" in rule.title_tr.lower() and "candidate" in rule.title_en.lower()


def graded(facts_: dict[str, Any]) -> dict[str, Grade | None]:
    findings = [m.rule for m in evaluate(facts_)]

    class Item:
        def __init__(self, rule: Any) -> None:
            self.rule_id, self.category = rule.id, rule.category
            self.severity, self.confidence = rule.severity, rule.confidence

    return {g.category: g.grade for g in grade_categories([Item(f) for f in findings], facts_)}


def test_new_categories_are_not_graded_without_data() -> None:
    grades = graded({})
    for category in ("tls", "web", "exposure", "takeover"):
        assert grades[category] is None


def test_new_categories_are_graded() -> None:
    clean = {
        "tls": {"checked": 3},
        "web": {"checked": 3},
        "internetdb": {"checked": 1},
        "asn": {"checked": 1},
        "takeover": {"checked": 5},
    }
    assert {graded(clean)[c] for c in ("tls", "web", "exposure", "takeover")} == {Grade.A}
    broken = {**clean, "takeover": {"checked": 5, "claimable": {"count": 1, "names": []}}}
    assert graded(broken)["takeover"] is Grade.F


def test_unverified_cves_cannot_lower_exposure_below_b() -> None:
    grades = graded({"internetdb": {"checked": 1, "cves": {"count": 3, "names": []}}})
    assert grades["exposure"] is Grade.B


def test_exposure_needs_internetdb_whatever_else_is_known() -> None:
    """Even a finding from the ASN lookup cannot carry the grade."""
    facts = {
        "internetdb": {"checked": None},
        "asn": {"checked": 3, "exposed_origin": {"count": 1, "names": []}},
    }
    assert graded(facts)["exposure"] is None
    assert graded({"internetdb": {"checked": 1}, "asn": {"checked": None}})["exposure"] is Grade.A
