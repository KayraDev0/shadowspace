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


@pytest.mark.parametrize(
    ("value", "expected"), [(True, {"DNS-003"}), (False, set()), (None, set())]
)
def test_axfr_open(value: bool | None, expected: set[str]) -> None:
    assert fired("axfr", open=value, open_servers=["ns1.example.com (192.0.2.1)"]) == expected
