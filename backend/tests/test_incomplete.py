import pytest

from app.services.scan_state import incomplete_categories

CATEGORIES = {
    "tls": "tls",
    "http": "web",
    "targets": "targets",
    "internetdb": "exposure",
    "subdomain_dns": "subdomain",
    "wayback": "subdomain",
}


def state(*warnings: str, status: str = "done") -> dict[str, object]:
    return {"status": status, "errors": [], "warnings": list(warnings)}


@pytest.mark.parametrize(
    ("statuses", "expected"),
    [
        ({"tls": state()}, set()),
        ({"tls": state("tls_handshake_failures|count=1")}, set()),
        ({"tls": state("contact_incomplete|checked=1|total=2")}, {"tls"}),
        ({"internetdb": state("rate_limited")}, {"exposure"}),
        # A limit is not missing data: the grade states its coverage instead.
        ({"targets": state("host_limit|limit=1|skipped=2")}, set()),
        ({"targets": state("address_limit|limit=200")}, set()),
        # SUBDOMAIN_MAX is coverage; anything else a subdomain source says is not.
        ({"subdomain_dns": state("subdomain_limit|limit=1|dropped=2")}, set()),
        ({"wayback": state("subdomain_limit|limit=2|dropped=2")}, set()),
        ({"wayback": state("truncated|limit=5")}, {"subdomain"}),
        ({"wayback": state("subdomain_limit|limit=2|dropped=2", "rate_limited")}, {"subdomain"}),
        ({"http": state(status="error")}, {"web"}),
        ({"http": state(status="skipped")}, set()),
    ],
)
def test_partial_data_marks_the_grade_incomplete(
    statuses: dict[str, object], expected: set[str]
) -> None:
    assert incomplete_categories(statuses, CATEGORIES) == expected
