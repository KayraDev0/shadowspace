from typing import Any

import pytest

from tests.rules.helpers import fired

BASE: dict[str, dict[str, Any]] = {
    "spf": {"present": True, "record_count": 1, "all": "-all", "strict": True, "lookup_count": 2},
    "dmarc": {
        "present": True,
        "valid": True,
        "rejects": True,
        "policy": "reject",
        "rua": ["mailto:dmarc@example.com"],
    },
    "dkim": {"found": True},
    "mx": {"present": True, "null_mx": False, "accepts_mail": True},
}


def check(**changes: dict[str, Any]) -> set[str]:
    sections = {key: {**value, **changes.get(key, {})} for key, value in BASE.items()}
    return fired("email", **sections)


def test_healthy_configuration_fires_nothing() -> None:
    assert check() == set()


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ({"spf": {"present": False, "record_count": 0, "all": None}}, {"EMAIL-001"}),
        ({"spf": {"all": "+all"}}, {"EMAIL-002"}),
        ({"dmarc": {"policy": "none"}}, {"EMAIL-003"}),
        ({"spf": {"all": "?all"}}, {"EMAIL-004"}),
        ({"spf": {"all": "~all"}}, {"EMAIL-005"}),
        ({"spf": {"lookup_count": 11}}, {"EMAIL-006"}),
        ({"spf": {"lookup_count": 10}}, set()),
        ({"spf": {"record_count": 2, "all": None}}, {"EMAIL-007"}),
        ({"dmarc": {"present": False, "valid": None, "policy": None}}, {"EMAIL-008"}),
        ({"dmarc": {"valid": False, "policy": None}}, {"EMAIL-008"}),
        ({"dmarc": {"rua": []}}, {"EMAIL-009"}),
        ({"dkim": {"found": False}}, {"EMAIL-010"}),
    ],
)
def test_rule(changes: dict[str, dict[str, Any]], expected: set[str]) -> None:
    assert check(**changes) == expected


@pytest.mark.parametrize("mx", [{"present": False}, {"present": True, "null_mx": True}])
@pytest.mark.parametrize(
    ("spf_strict", "dmarc_rejects", "fires"),
    [
        (True, True, False),
        (False, True, True),
        (True, False, True),
        (False, False, True),
        (None, True, False),
        (None, False, True),
        (True, None, False),
    ],
)
def test_non_mail_domain_lockdown(
    mx: dict[str, Any], spf_strict: bool | None, dmarc_rejects: bool | None, fires: bool
) -> None:
    ids = check(
        mx={**mx, "accepts_mail": False},
        spf={"strict": spf_strict},
        dmarc={"rejects": dmarc_rejects},
    )
    assert ("EMAIL-011" in ids) is fires


@pytest.mark.parametrize("accepts_mail", [True, None])
def test_lockdown_needs_a_domain_known_not_to_receive_mail(accepts_mail: bool | None) -> None:
    ids = check(mx={"accepts_mail": accepts_mail}, spf={"strict": False})
    assert "EMAIL-011" not in ids


def test_unknown_facts_fire_nothing() -> None:
    assert fired("email") == set()
    unknown = {key: dict.fromkeys(value) for key, value in BASE.items()}
    assert fired("email", **unknown) == set()
