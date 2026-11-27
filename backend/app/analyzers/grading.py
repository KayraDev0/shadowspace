"""Explainable A–F grade per category. There is deliberately no single overall score.

* The grade follows the worst severity: none/info A, low B, medium C, high D, critical F.
* Three or more findings at a medium or high worst severity lower it by one step.
* Low-confidence findings can never lower a grade below B.
* A category without the data it needs gets no grade, whatever else is known or found:
  unknown is not the same as fine. "Incomplete" is only said of a grade that rests on
  part of the data.
* TLS and web are judged host by host. Web needs a page, over HTTP or HTTPS; TLS needs a
  completed handshake. Without it on any host there is no grade, and one host without it
  makes the grade incomplete. Hosts that offer no TLS are not missing data (the web rules
  report them): if that is why there was no handshake, TLS is "not used".
* HTTPS that could not be seen (reset, timeout, server error) on a host whose HTTP page
  was judged also makes the web grade incomplete: HSTS and the other HTTPS checks are
  missing.
* Without a CNAME to a third party there is nothing to examine for takeover, so there
  is no grade; an A means such records were examined and none is a candidate.
* What a configured limit left out does not make a grade incomplete; the grade says how
  far it reaches (`coverage`).
"""

from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from enum import StrEnum
from typing import Any, Protocol

from app.analyzers.https_offer import Offer, TlsCoverage
from app.analyzers.risk_engine import Facts, lookup
from app.models.enums import Confidence, Severity


class Grade(StrEnum):
    A = "A"
    B = "B"
    C = "C"
    D = "D"
    F = "F"


class GradeReason(StrEnum):
    NO_ISSUES = "no_issues"
    WORST_SEVERITY = "worst_severity"
    REPEATED = "repeated"
    NOT_EVALUATED = "not_evaluated"
    TLS_NOT_USED = "tls_not_used"
    NO_CNAME = "no_cname"


# Category -> facts of which at least one must be known to grade it.
CATEGORY_PROBES: dict[str, tuple[str, ...]] = {
    "domain": ("domain.days_until_expiry", "domain.age_days"),
    "dns": ("dns.dnssec.enabled", "dns.caa.present"),
    "email": ("email.spf.present", "email.dmarc.present", "email.dkim.found"),
    "subdomain": ("subdomain.counts.total", "subdomain.wildcard.enabled"),
    "tls": ("tls.checked",),
    "web": ("web.checked",),
    # Ports and CVEs are what this category is about: without them there is no grade.
    "exposure": ("internetdb.checked",),
    "takeover": ("takeover.checked",),
}
# Facts that add to a grade but cannot carry one.
_SUPPLEMENTARY_PROBES: dict[str, tuple[str, ...]] = {"exposure": ("asn.checked",)}
_SUBDOMAIN_SOURCES = ("crtsh", "certspotter", "wayback", "otx", "hackertarget", "subfinder")

_RANK = list(Severity)  # declared from info (0) to critical (4)
_BASE_GRADE = {
    Severity.INFO: Grade.A,
    Severity.LOW: Grade.B,
    Severity.MEDIUM: Grade.C,
    Severity.HIGH: Grade.D,
    Severity.CRITICAL: Grade.F,
}
_LOWER = {Grade.C: Grade.D, Grade.D: Grade.F}
_REPEAT_THRESHOLD = 3


def _page_fetched(host: Mapping[str, Any]) -> bool:
    """A page over HTTP or HTTPS. A redirect that was not followed and a server error
    leave it unseen."""

    def fetched(side: Mapping[str, Any]) -> bool:
        status = side.get("status")
        return side.get("stop") is None and isinstance(status, int) and status < 500

    return fetched(host.get("http") or {}) or fetched(host.get("https") or {})


def _coverage_of_tls(host: Mapping[str, Any]) -> str:
    # `tls_coverage` comes from `https_offer`; alone, only the status is known.
    if "tls_coverage" in host:
        return str(host["tls_coverage"])
    done = host.get("status") == "ok"
    return (TlsCoverage.COMPLETED if done else TlsCoverage.FAILED).value


# How the HTTP step ends when HTTPS could not be seen because of the connection.
_CONNECTION_STOPS = frozenset({"error", "no_answer", "port_closed"})


def _https_unseen(host: Mapping[str, Any]) -> bool:
    """HTTPS may be there but was not seen, so its own checks could not be made."""
    if host.get("https_offer") in (Offer.REFUSED, Offer.SILENT):
        # Known not to be offered: a finding, not a gap.
        return False
    https = host.get("https") or {}
    status = https.get("status")
    failed = isinstance(status, int) and status >= 500
    return failed or https.get("stop") in _CONNECTION_STOPS


@dataclass(frozen=True)
class _Hosts:
    has_data: bool
    missing_data: bool
    tls_not_used: bool = False
    # Hosts judged on their HTTP page alone because HTTPS could not be seen.
    https_unseen: int = 0


def _judged_hosts(category: str, facts: Facts) -> _Hosts | None:
    """None for other categories or without host records."""
    if category not in ("tls", "web"):
        return None
    hosts = lookup(facts, f"{category}.hosts")
    if not isinstance(hosts, list):
        return None
    # A wildcard's default answer is not judged, so it cannot count either way.
    judged = [host for host in hosts if not host.get("wildcard_default")]
    if category == "web":
        pages = [_page_fetched(host) for host in judged]
        unseen = sum(page and _https_unseen(host) for host, page in zip(judged, pages, strict=True))
        return _Hosts(any(pages), not all(pages) or unseen > 0, https_unseen=unseen)
    seen = [_coverage_of_tls(host) for host in judged]
    done = TlsCoverage.COMPLETED in seen
    return _Hosts(
        done,
        any(item in (TlsCoverage.NO_ANSWER, TlsCoverage.FAILED) for item in seen),
        not done and TlsCoverage.NOT_OFFERED in seen and TlsCoverage.FAILED not in seen,
    )


class LimitKind(StrEnum):
    HOST = "host"
    SUBDOMAIN = "subdomain"
    ADDRESS = "address"


@dataclass(frozen=True)
class Coverage:
    """How much of what a category could have looked at a configured limit let through."""

    limit: LimitKind
    selected: int
    total: int
    # More was left out than can be counted, so `total` is a lower bound.
    at_least: bool = False


# Category -> the limit that narrows it and where its two numbers are: how many were
# taken, and either how many there were or how many were left out.
_LIMITS: dict[str, tuple[LimitKind, str, str]] = {
    "tls": (LimitKind.HOST, "targets.counts.selected", "targets.counts.over_limit"),
    "web": (LimitKind.HOST, "targets.counts.selected", "targets.counts.over_limit"),
    "subdomain": (LimitKind.SUBDOMAIN, "subdomain.limited.selected", "subdomain.limited.skipped"),
    "exposure": (
        LimitKind.ADDRESS,
        "targets.address_limit.selected",
        "targets.address_limit.skipped",
    ),
}


def _coverage(category: str, facts: Facts) -> tuple[Coverage, ...]:
    if category not in _LIMITS:
        return ()
    kind, taken, left = _LIMITS[category]
    selected, skipped = lookup(facts, taken), lookup(facts, left)
    if not isinstance(selected, int) or not isinstance(skipped, int) or not skipped:
        return ()
    at_least = kind is LimitKind.SUBDOMAIN and lookup(facts, "subdomain.limited.at_least") is True
    return (Coverage(kind, selected, selected + skipped, at_least),)


class Graded(Protocol):
    @property
    def rule_id(self) -> str: ...
    @property
    def category(self) -> str: ...
    @property
    def severity(self) -> Severity: ...
    @property
    def confidence(self) -> Confidence: ...


@dataclass(frozen=True)
class CategoryGrade:
    category: str
    grade: Grade | None
    reason: GradeReason
    worst_severity: Severity | None
    counts: dict[Severity, int]
    rule_ids: list[str]  # the findings that decided the grade
    incomplete: bool
    # Empty unless a limit left something out.
    coverage: tuple[Coverage, ...] = ()
    https_unseen: int = 0


def grade_categories(
    findings: Sequence[Graded], facts: Facts, incomplete: frozenset[str] = frozenset()
) -> list[CategoryGrade]:
    """`incomplete` lists categories whose collector reported errors."""
    grades = []
    for category, probes in CATEGORY_PROBES.items():
        own = [f for f in findings if f.category == category]
        hosts = _judged_hosts(category, facts)
        if hosts is not None and hosts.tls_not_used:
            grade = CategoryGrade(
                category,
                None,
                GradeReason.TLS_NOT_USED,
                None,
                dict(Counter(f.severity for f in own)),
                [],
                hosts.missing_data,
            )
        else:
            partial = (
                category in incomplete
                or (hosts is not None and hosts.missing_data)
                or any(
                    lookup(facts, probe) is None
                    for probe in (*probes, *_SUPPLEMENTARY_PROBES.get(category, ()))
                )
            )
            has_data = hosts.has_data if hosts is not None else _has_data(category, facts, probes)
            grade = _grade(category, own, has_data, partial)
            if category == "takeover" and not own and _nothing_to_examine(facts):
                grade = replace(
                    grade,
                    grade=None,
                    # Cut short before looking at any record: that is not "there is none".
                    reason=GradeReason.NOT_EVALUATED if partial else GradeReason.NO_CNAME,
                )
        grades.append(
            replace(
                grade,
                coverage=_coverage(category, facts),
                # Only worth saying about a grade that exists.
                https_unseen=hosts.https_unseen if hosts and grade.grade else 0,
            )
        )
    return grades


def _nothing_to_examine(facts: Facts) -> bool:
    """Names were looked at and none has a CNAME that leads to a third party."""
    return bool(lookup(facts, "takeover.checked")) and lookup(facts, "takeover.third_party") == 0


def _has_data(category: str, facts: Facts, probes: tuple[str, ...]) -> bool:
    if category == "subdomain":
        # Zero names is a result only if somebody was there to report them.
        return bool(
            lookup(facts, "subdomain.counts.total")
            or lookup(facts, "subdomain.wildcard.enabled")
            or any(lookup(facts, f"{source}.answered") for source in _SUBDOMAIN_SOURCES)
        )
    return any(lookup(facts, probe) is not None for probe in probes)


def _effective_severity(finding: Graded) -> Severity:
    if finding.confidence is Confidence.LOW:
        return min(finding.severity, Severity.LOW, key=_RANK.index)
    return finding.severity


def _grade(category: str, findings: list[Graded], has_data: bool, partial: bool) -> CategoryGrade:
    counts = dict(Counter(f.severity for f in findings))
    if not has_data:
        return CategoryGrade(category, None, GradeReason.NOT_EVALUATED, None, counts, [], True)

    worst = max((_effective_severity(f) for f in findings), key=_RANK.index, default=Severity.INFO)
    grade = _BASE_GRADE[worst]
    if grade is Grade.A:
        return CategoryGrade(category, grade, GradeReason.NO_ISSUES, None, counts, [], partial)

    deciding = [f.rule_id for f in findings if _effective_severity(f) is worst]
    reason = GradeReason.WORST_SEVERITY
    if len(deciding) >= _REPEAT_THRESHOLD and grade in _LOWER:
        grade, reason = _LOWER[grade], GradeReason.REPEATED
    return CategoryGrade(category, grade, reason, worst, counts, sorted(deciding), partial)
