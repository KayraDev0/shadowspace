import pytest

from app.collectors.subdomain_facts import SubdomainStatus, Verified, is_noise_candidate

RESOLVED = SubdomainStatus.RESOLVED
UNRESOLVED = SubdomainStatus.UNRESOLVED
WILDCARD = SubdomainStatus.WILDCARD


@pytest.mark.parametrize(
    ("status", "sources", "dns_error", "expected"),
    [
        (RESOLVED, ("wayback",), False, "high"),
        (UNRESOLVED, ("crtsh",), False, "high"),
        (UNRESOLVED, ("certspotter", "wayback"), False, "high"),
        (UNRESOLVED, ("hackertarget", "wayback"), False, "medium"),
        # Not covered by the three definitions: one source, but not the archive.
        (UNRESOLVED, ("hackertarget",), False, "medium"),
        (UNRESOLVED, ("otx", "wayback"), True, "medium"),
        (UNRESOLVED, ("wayback",), False, "low"),
        (UNRESOLVED, ("wayback",), True, "low"),
    ],
)
def test_confidence(
    status: SubdomainStatus, sources: tuple[str, ...], dns_error: bool, expected: str
) -> None:
    item = Verified("a.example.com", status, sources, dns_error=dns_error)
    assert item.confidence == expected


@pytest.mark.parametrize(
    "records",
    [
        {"a": ("93.184.215.14",)},
        {"aaaa": ("2606:4700:4700::1111",)},
        {"cname_chain": ("gone.hosting.test",)},
    ],
)
@pytest.mark.parametrize("status", [RESOLVED, UNRESOLVED, WILDCARD])
@pytest.mark.parametrize("dns_error", [False, True])
def test_any_live_record_means_high_confidence(
    records: dict[str, tuple[str, ...]], status: SubdomainStatus, dns_error: bool
) -> None:
    item = Verified("a.example.com", status, ("wayback",), dns_error=dns_error, **records)  # type: ignore[arg-type]
    assert item.confidence == "high"
    assert not is_noise_candidate(item)


def test_only_names_without_any_record_can_be_noise() -> None:
    assert is_noise_candidate(Verified("a.example.com", UNRESOLVED, ("wayback",)))
