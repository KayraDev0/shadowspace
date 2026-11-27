import pytest

from tests.rules.helpers import fired


@pytest.mark.parametrize(
    ("days", "expected"),
    [
        (-5, {"DOMAIN-001"}),
        (0, {"DOMAIN-001"}),
        (30, {"DOMAIN-001"}),
        (31, {"DOMAIN-002"}),
        (90, {"DOMAIN-002"}),
        (91, set()),
        (None, set()),
    ],
)
def test_expiry(days: int | None, expected: set[str]) -> None:
    assert fired("domain", days_until_expiry=days) == expected


@pytest.mark.parametrize(
    ("age", "expected"),
    [(0, {"DOMAIN-003"}), (29, {"DOMAIN-003"}), (30, set()), (-1, set()), (None, set())],
)
def test_young_domain(age: int | None, expected: set[str]) -> None:
    assert fired("domain", age_days=age) == expected
