from dataclasses import dataclass

import pytest

from app.analyzers.grading import Grade, GradeReason, grade_categories
from app.models.enums import Confidence, Severity

KNOWN = {"dns": {"dnssec": {"enabled": True}, "caa": {"present": True}}}


@dataclass(frozen=True)
class Item:
    severity: Severity
    confidence: Confidence = Confidence.HIGH
    rule_id: str = "DNS-001"
    category: str = "dns"


def dns_grade(*items: Item) -> tuple[Grade | None, GradeReason]:
    result = next(g for g in grade_categories(items, KNOWN) if g.category == "dns")
    return result.grade, result.reason


@pytest.mark.parametrize(
    ("severity", "grade"),
    [
        (Severity.INFO, Grade.A),
        (Severity.LOW, Grade.B),
        (Severity.MEDIUM, Grade.C),
        (Severity.HIGH, Grade.D),
        (Severity.CRITICAL, Grade.F),
    ],
)
def test_worst_severity_decides(severity: Severity, grade: Grade) -> None:
    assert dns_grade(Item(severity), Item(Severity.INFO))[0] is grade


def test_repeated_findings_lower_the_grade() -> None:
    assert dns_grade(*[Item(Severity.MEDIUM)] * 3) == (Grade.D, GradeReason.REPEATED)


def test_low_confidence_cannot_go_below_b() -> None:
    assert dns_grade(Item(Severity.HIGH, Confidence.LOW))[0] is Grade.B


def test_no_data_means_no_grade() -> None:
    for result in grade_categories([], {}):
        assert (result.grade, result.reason) == (None, GradeReason.NOT_EVALUATED)


def test_partial_data_is_flagged() -> None:
    facts = {"dns": {"dnssec": {"enabled": True}, "caa": {"present": None}}}
    result = next(g for g in grade_categories([], facts) if g.category == "dns")
    assert (result.grade, result.incomplete) == (Grade.A, True)


def test_subdomain_category_is_graded() -> None:
    facts = {"subdomain": {"counts": {"total": 3}, "wildcard": {"enabled": False}}}
    finding = Item(Severity.LOW, rule_id="SUBDOMAIN-002", category="subdomain")
    result = next(g for g in grade_categories([finding], facts) if g.category == "subdomain")
    assert (result.grade, result.rule_ids, result.incomplete) == (Grade.B, ["SUBDOMAIN-002"], False)


def grade_of(category: str, facts: dict[str, dict[str, object]]) -> tuple[Grade | None, bool]:
    result = next(g for g in grade_categories([], facts) if g.category == category)
    return result.grade, result.incomplete


def test_no_subdomains_is_graded_only_if_a_source_answered() -> None:
    nothing = {"counts": {"total": 0}, "wildcard": {"enabled": False}}
    silent = {"subdomain": nothing, "crtsh": {"found": 0, "answered": False}}
    assert grade_of("subdomain", silent) == (None, True)
    answered = {"subdomain": nothing, "crtsh": {"found": 0, "answered": True}}
    assert grade_of("subdomain", answered) == (Grade.A, False)


def test_supplementary_data_alone_is_not_partial_data() -> None:
    assert grade_of("exposure", {"asn": {"checked": 2}}) == (None, True)
    assert grade_of("exposure", {"internetdb": {"checked": 2}}) == (Grade.A, True)


def side(status: int | None = 200, stop: str | None = None) -> dict[str, object]:
    return {"status": status, "stop": stop}


def web_host(http: dict[str, object], https: dict[str, object]) -> dict[str, object]:
    return {"http": http, "https": https}


NOTHING = [
    side(None, "error"),
    side(None, "port_closed"),
    side(None, "no_answer"),
    # A redirect that was not followed, and a server error.
    side(301, "out_of_scope"),
    side(503),
]


def surface(category: str, *hosts: dict[str, object]) -> tuple[Grade | None, bool]:
    return grade_of(category, {category: {"checked": 1, "hosts": list(hosts)}})


@pytest.mark.parametrize("missing", NOTHING)
def test_web_without_any_page_is_not_graded(missing: dict[str, object]) -> None:
    assert surface("web", web_host(missing, missing)) == (None, True)


@pytest.mark.parametrize("missing", NOTHING)
def test_a_page_over_either_scheme_is_enough_to_grade(missing: dict[str, object]) -> None:
    assert surface("web", web_host(side(), missing))[0] is Grade.A
    assert surface("web", web_host(missing, side())) == (Grade.A, False)


def web_grade(*hosts: dict[str, object]) -> tuple[Grade | None, bool, int]:
    facts = {"web": {"checked": 1, "hosts": list(hosts)}}
    result = next(g for g in grade_categories([], facts) if g.category == "web")
    return result.grade, result.incomplete, result.https_unseen


@pytest.mark.parametrize(
    "https",
    [side(None, "error"), side(None, "no_answer"), side(None, "port_closed"), side(503)],
)
@pytest.mark.parametrize("offer", ["unknown", "offered"])
def test_https_that_could_not_be_seen_makes_the_web_grade_incomplete(
    https: dict[str, object], offer: str
) -> None:
    unseen = {**web_host(side(), https), "https_offer": offer}
    seen = {**web_host(side(), side()), "https_offer": "offered"}
    assert web_grade(seen, unseen) == (Grade.A, True, 1)


@pytest.mark.parametrize("offer", ["refused", "silent"])
def test_https_that_is_not_offered_is_not_a_gap(offer: str) -> None:
    plain = {**web_host(side(), side(None, "no_answer")), "https_offer": offer}
    assert web_grade(plain) == (Grade.A, False, 0)


def test_a_redirect_that_was_not_followed_is_not_a_connection_problem() -> None:
    elsewhere = web_host(side(), side(301, "out_of_scope"))
    assert web_grade(elsewhere) == (Grade.A, False, 0)


@pytest.mark.parametrize("missing", NOTHING)
def test_a_host_without_any_page_makes_the_web_grade_incomplete(
    missing: dict[str, object],
) -> None:
    hosts = (web_host(side(), side()), web_host(missing, missing))
    assert surface("web", *hosts) == (Grade.A, True)


def tls_result(*coverage: str) -> tuple[Grade | None, GradeReason, bool]:
    # As the TLS step writes it: the number of completed handshakes, or None.
    checked = coverage.count("completed") or None
    facts = {"tls": {"checked": checked, "hosts": [{"tls_coverage": c} for c in coverage]}}
    result = next(g for g in grade_categories([], facts) if g.category == "tls")
    return result.grade, result.reason, result.incomplete


@pytest.mark.parametrize(
    ("coverage", "expected"),
    [
        (("completed", "completed"), (Grade.A, GradeReason.NO_ISSUES, False)),
        # Offering no TLS is the web category's finding, not missing data here.
        (("completed", "not_offered"), (Grade.A, GradeReason.NO_ISSUES, False)),
        (("completed", "failed"), (Grade.A, GradeReason.NO_ISSUES, True)),
        (("completed", "no_answer"), (Grade.A, GradeReason.NO_ISSUES, True)),
        (("not_offered",), (None, GradeReason.TLS_NOT_USED, False)),
        # Silent hosts do not speak against it.
        (("not_offered", "no_answer"), (None, GradeReason.TLS_NOT_USED, True)),
        # A connection problem may hide TLS.
        (("not_offered", "failed"), (None, GradeReason.NOT_EVALUATED, True)),
        (("failed",), (None, GradeReason.NOT_EVALUATED, True)),
        (("no_answer",), (None, GradeReason.NOT_EVALUATED, True)),
    ],
)
def test_tls_tells_not_used_from_not_evaluated(
    coverage: tuple[str, ...], expected: tuple[Grade | None, GradeReason, bool]
) -> None:
    assert tls_result(*coverage) == expected


@pytest.mark.parametrize("state", ["closed", "unreachable", "handshake_failed", "blocked"])
def test_without_the_web_view_only_a_completed_handshake_is_data(state: str) -> None:
    done, missing = {"status": "ok"}, {"status": state}
    assert surface("tls", missing, missing) == (None, True)
    assert surface("tls", done, missing) == (Grade.A, True)
    assert surface("tls", done, done) == (Grade.A, False)


@pytest.mark.parametrize(
    ("category", "seen", "unseen"),
    [
        ("tls", {"status": "ok"}, {"status": "unreachable"}),
        ("web", web_host(side(), side()), web_host(NOTHING[0], NOTHING[0])),
    ],
)
def test_wildcard_default_answers_count_neither_way(
    category: str, seen: dict[str, object], unseen: dict[str, object]
) -> None:
    default = {"wildcard_default": True}
    assert surface(category, seen, {**unseen, **default}) == (Grade.A, False)
    assert surface(category, unseen, {**seen, **default}) == (None, True)


def test_limits_are_coverage_not_missing_data() -> None:
    facts: dict[str, dict[str, object]] = {
        "targets": {
            "counts": {"selected": 1, "over_limit": 80, "wildcard_skipped": 3},
            "address_limit": {"selected": 200, "skipped": 50},
        },
        "subdomain": {
            "counts": {"total": 100},
            "wildcard": {"enabled": False},
            "limited": {"selected": 100, "skipped": 900},
        },
        "tls": {"checked": 1, "hosts": [{"status": "ok"}]},
        "web": {"checked": 1, "hosts": [web_host(side(), side())]},
        "internetdb": {"checked": 1},
        "asn": {"checked": 1},
        "takeover": {"checked": 1},
    }
    grades = {g.category: g for g in grade_categories([], facts)}
    shown = {
        name: [(c.limit.value, c.selected, c.total) for c in grade.coverage]
        for name, grade in grades.items()
        if grade.coverage
    }
    assert shown == {
        "tls": [("host", 1, 81)],
        "web": [("host", 1, 81)],
        "subdomain": [("subdomain", 100, 1000)],
        "exposure": [("address", 200, 250)],
    }
    assert not any(grades[name].incomplete for name in shown)
    nothing_left_out = {
        **facts,
        "targets": {"counts": {"selected": 1, "over_limit": 0}},
        "subdomain": {**facts["subdomain"], "limited": {"selected": 100, "skipped": 0}},
    }
    assert all(g.coverage == () for g in grade_categories([], nothing_left_out))


def test_a_lower_bound_is_marked_on_the_coverage() -> None:
    limited = {"selected": 100, "skipped": 900, "at_least": True}
    facts = {"subdomain": {"counts": {"total": 100}, "limited": limited}}
    result = next(g for g in grade_categories([], facts) if g.category == "subdomain")
    assert [(c.total, c.at_least) for c in result.coverage] == [(1000, True)]


@pytest.mark.parametrize(
    ("takeover", "incomplete", "expected"),
    [
        # No CNAME to a third party: nothing was there to grade.
        ({"checked": 7, "third_party": 0}, False, (None, GradeReason.NO_CNAME)),
        # Examined and clean.
        ({"checked": 7, "third_party": 2}, False, (Grade.A, GradeReason.NO_ISSUES)),
        # Cut short before any record was looked at.
        ({"checked": 7, "third_party": 0}, True, (None, GradeReason.NOT_EVALUATED)),
        ({"checked": None, "third_party": 0}, False, (None, GradeReason.NOT_EVALUATED)),
    ],
)
def test_takeover_is_graded_only_when_a_cname_was_examined(
    takeover: dict[str, object], incomplete: bool, expected: tuple[Grade | None, GradeReason]
) -> None:
    partial = frozenset({"takeover"}) if incomplete else frozenset()
    grades = grade_categories([], {"takeover": takeover}, partial)
    result = next(g for g in grades if g.category == "takeover")
    assert (result.grade, result.reason) == expected
