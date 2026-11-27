import pytest

from tests.rules.helpers import fired


@pytest.mark.parametrize(
    ("value", "expected"), [(False, {"DNS-001"}), (True, set()), (None, set())]
)
def test_dnssec(value: bool | None, expected: set[str]) -> None:
    assert fired("dns", dnssec={"enabled": value}) == expected


@pytest.mark.parametrize(
    ("value", "expected"), [(False, {"DNS-002"}), (True, set()), (None, set())]
)
def test_caa(value: bool | None, expected: set[str]) -> None:
    assert fired("dns", caa={"present": value}) == expected
