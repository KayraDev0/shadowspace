"""Whether a host offers TLS, and which web finding that leads to."""

from typing import Any

import pytest

from app.analyzers.grading import Grade, GradeReason, grade_categories
from app.analyzers.https_offer import Offer, TlsCoverage, tls_coverage, web_offer, with_https_offer
from app.analyzers.risk_engine import evaluate

HOST = "www.example.com"


def side(status: int | None = None, stop: str | None = None) -> dict[str, Any]:
    return {"status": status, "stop": stop}


def web(
    https: dict[str, Any], http: dict[str, Any] | None = None, host: str = HOST
) -> dict[str, Any]:
    http = side(200) if http is None else http
    unavailable = http["status"] is None and https["status"] is None
    return {"host": host, "http": http, "https": https, "ports_unavailable": unavailable}


def tls(status: str, **extra: Any) -> dict[str, Any]:
    return {"host": HOST, "status": status, **extra}


REFUSED = side(stop="port_closed")
SILENT = side(stop="no_answer")


@pytest.mark.parametrize(
    ("https", "handshake", "offer", "coverage"),
    [
        (REFUSED, tls("closed"), Offer.REFUSED, TlsCoverage.NOT_OFFERED),
        (SILENT, tls("unreachable"), Offer.SILENT, TlsCoverage.NOT_OFFERED),
        # A reset, a handshake timeout and a failed handshake settle nothing.
        (SILENT, tls("unreachable", reset=True), Offer.UNKNOWN, TlsCoverage.FAILED),
        (side(stop="error"), tls("unreachable"), Offer.UNKNOWN, TlsCoverage.FAILED),
        (side(stop="error"), tls("handshake_failed"), Offer.UNKNOWN, TlsCoverage.FAILED),
        (SILENT, tls("handshake_failed", incomplete=True), Offer.UNKNOWN, TlsCoverage.FAILED),
        (SILENT, tls("blocked"), Offer.UNKNOWN, TlsCoverage.FAILED),
        # One step getting through is enough to know TLS is there.
        (SILENT, tls("ok"), Offer.OFFERED, TlsCoverage.COMPLETED),
        (side(200), tls("unreachable"), Offer.OFFERED, TlsCoverage.FAILED),
        (side(503), tls("closed"), Offer.OFFERED, TlsCoverage.FAILED),
    ],
)
def test_offer(
    https: dict[str, Any], handshake: dict[str, Any], offer: Offer, coverage: TlsCoverage
) -> None:
    assert web_offer(web(https), handshake) is offer
    assert tls_coverage(handshake, web(https)) is coverage


def test_a_host_answering_on_neither_port_offers_no_conclusion() -> None:
    record = web(SILENT, http=side(stop="no_answer"))
    assert web_offer(record, tls("unreachable")) is Offer.UNKNOWN
    assert tls_coverage(tls("unreachable"), record) is TlsCoverage.NO_ANSWER
    assert tls_coverage(tls("unreachable"), None) is TlsCoverage.FAILED


def facts(*hosts: tuple[str, dict[str, Any], str]) -> dict[str, Any]:
    """(name, https side, TLS status); none of them redirects to HTTPS."""
    return {
        "tls": {"checked": None, "hosts": [{"host": n, "status": s} for n, _, s in hosts]},
        "web": {
            "checked": len(hosts),
            "hosts": [web(https, host=name) for name, https, _ in hosts],
            "no_https_redirect": {"count": len(hosts), "names": [{"host": n} for n, *_ in hosts]},
        },
    }


def listed(findings: dict[str, Any], rule: str, fact: str) -> list[str]:
    return [entry["host"] for entry in findings[rule][fact]]


def test_no_host_gets_both_https_findings() -> None:
    derived = with_https_offer(
        facts(
            ("plain.example.com", REFUSED, "closed"),
            ("quiet.example.com", SILENT, "unreachable"),
            ("both.example.com", side(200), "ok"),
            ("broken.example.com", side(stop="error"), "unreachable"),
        )
    )
    found = {m.rule.id: m.evidence for m in evaluate(derived)}
    assert listed(found, "WEB-009", "web.https_refused.names") == ["plain.example.com"]
    assert listed(found, "WEB-010", "web.https_silent.names") == ["quiet.example.com"]
    # Only where HTTPS is known to exist; "broken" gets none of the three.
    assert listed(found, "WEB-001", "web.no_https_redirect.names") == ["both.example.com"]


def test_an_http_only_site_is_graded_and_tls_is_not_used() -> None:
    derived = with_https_offer(facts(("plain.example.com", SILENT, "unreachable")))
    matches = [m.rule for m in evaluate(derived)]

    class Item:
        def __init__(self, rule: Any) -> None:
            self.rule_id, self.category = rule.id, rule.category
            self.severity, self.confidence = rule.severity, rule.confidence

    grades = {g.category: g for g in grade_categories([Item(r) for r in matches], derived)}
    assert (grades["web"].grade, grades["web"].incomplete) == (Grade.D, False)
    assert (grades["tls"].grade, grades["tls"].reason) == (None, GradeReason.TLS_NOT_USED)


def test_wildcard_default_hosts_are_not_reported() -> None:
    stored = facts(("plain.example.com", REFUSED, "closed"))
    stored["web"]["hosts"][0]["wildcard_default"] = True
    assert with_https_offer(stored)["web"]["https_refused"]["count"] == 0


def test_the_stored_facts_are_not_changed() -> None:
    stored = facts(("plain.example.com", REFUSED, "closed"))
    with_https_offer(stored)
    assert "https_offer" not in stored["web"]["hosts"][0]
    assert stored["web"]["no_https_redirect"]["count"] == 1
    assert with_https_offer({}) == {}
