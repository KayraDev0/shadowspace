from app.core.config import Settings
from app.services.scan_limits import ChangedLimit, changed_limits, with_recorded_limits

NOW = Settings(http_host_limit=100, subdomain_max=10_000)


def test_recorded_limits_are_compared_with_the_current_ones() -> None:
    facts = {"targets": {"limits": {"host_limit": 1, "subdomain_max": 10_000}}}
    assert changed_limits(facts, {}, NOW) == [ChangedLimit("HTTP_HOST_LIMIT", 1, 100)]
    same = {"targets": {"limits": {"host_limit": 100, "subdomain_max": 10_000}}}
    assert changed_limits(same, {}, NOW) == []


def test_a_wider_scan_than_now_is_reported_too() -> None:
    facts = {"targets": {"limits": {"host_limit": 500, "subdomain_max": 10_000}}}
    assert changed_limits(facts, {}, NOW) == [ChangedLimit("HTTP_HOST_LIMIT", 500, 100)]


def test_older_scans_are_read_from_their_warnings() -> None:
    status = {
        "targets": {"warnings": ["host_limit|limit=1|skipped=80", "host_patterns|summary=a"]},
        "subdomain_dns": {"warnings": ["subdomain_limit|limit=100|dropped=9"]},
        # A source cuts at a multiple of the setting, which is not the setting.
        "wayback": {"warnings": ["subdomain_limit|limit=200|dropped=1"]},
    }
    assert changed_limits({}, status, NOW) == [
        ChangedLimit("HTTP_HOST_LIMIT", 1, 100),
        ChangedLimit("SUBDOMAIN_MAX", 100, 10_000),
    ]


def test_nothing_is_claimed_when_the_scan_does_not_say() -> None:
    assert changed_limits({}, {}, NOW) == []
    assert changed_limits({"targets": {}}, {"targets": {"warnings": ["host_limit"]}}, NOW) == []


def test_what_subdomain_max_left_out_is_recovered_for_older_scans() -> None:
    facts = {"subdomain": {"counts": {"total": 100}}}
    status = {"subdomain_dns": {"warnings": ["subdomain_limit|limit=100|dropped=900"]}}
    assert with_recorded_limits(facts, status)["subdomain"]["limited"] == {
        "selected": 100,
        "skipped": 900,
    }
    assert "limited" not in facts["subdomain"]
    # What the scan recorded itself wins, and nothing is made up.
    recorded = {"subdomain": {"limited": {"selected": 5, "skipped": 0}}}
    assert with_recorded_limits(recorded, status) == recorded
    assert with_recorded_limits(facts, {}) == facts
    assert with_recorded_limits({}, status) == {}


def test_a_cut_made_by_a_source_makes_the_total_a_lower_bound() -> None:
    facts = {"subdomain": {"limited": {"selected": 100, "skipped": 900}}}
    status = {"crtsh": {"warnings": ["subdomain_limit|limit=1000|dropped=8000"]}}
    assert with_recorded_limits(facts, status)["subdomain"]["limited"] == {
        "selected": 100,
        "skipped": 900,
        "at_least": True,
    }
    assert "at_least" not in facts["subdomain"]["limited"]
