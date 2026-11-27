from typing import Any

import pytest

from tests.rules.helpers import fired

# rule id -> (fact path below `subdomain`, firing value, silent value)
CASES: dict[str, tuple[str, Any, Any]] = {
    "SUBDOMAIN-001": ("wildcard.enabled", True, False),
    "SUBDOMAIN-002": ("private_ip.count", 1, 0),
    "SUBDOMAIN-003": ("dev.count", 1, 0),
    "SUBDOMAIN-004": ("sensitive.count", 2, 0),
    "SUBDOMAIN-005": ("stale_certificates.count", 10, 9),
    "SUBDOMAIN-006": ("third_party_cname.count", 1, 0),
}


def facts(path: str, value: Any) -> dict[str, Any]:
    outer, inner = path.split(".")
    return {outer: {inner: value}}


@pytest.mark.parametrize("rule_id", CASES)
def test_rule_fires(rule_id: str) -> None:
    path, firing, _ = CASES[rule_id]
    assert fired("subdomain", **facts(path, firing)) == {rule_id}


@pytest.mark.parametrize("rule_id", CASES)
def test_rule_stays_silent(rule_id: str) -> None:
    path, _, silent = CASES[rule_id]
    assert rule_id not in fired("subdomain", **facts(path, silent))


def test_unknown_facts_fire_nothing() -> None:
    assert fired("subdomain", **facts("wildcard.enabled", None)) == set()
    assert fired("subdomain") == set()
