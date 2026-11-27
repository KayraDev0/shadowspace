"""The scan diff on in-memory scans: assets, findings, grades, scope, summary."""

from app.analyzers.grading import CATEGORY_PROBES
from app.models.enums import AssetType, Severity
from app.schemas.diff import Change, DiffMode, DiffOut, FindingNote, NotComparable
from app.services.diff import DiffOptions, diff_scans
from app.services.diff_summary import _ASSET_EN, _ASSET_TR, CATEGORY
from app.services.scan_data import ScanData
from tests.scans import COLLECTORS, DOMAIN, RULES, Assets, raw, scan, state, statuses, stored


def run(head: ScanData, base: ScanData, **options: object) -> DiffOut:
    return diff_scans(head, base, RULES, COLLECTORS, DiffOptions(**options))  # type: ignore[arg-type]


def assets_by(diff: DiffOut) -> dict[tuple[str, str], tuple[Change, bool, NotComparable | None]]:
    return {(a.type, a.value): (a.change, a.comparable, a.reason) for a in diff.assets}


def findings_by(diff: DiffOut) -> dict[tuple[str, Change], list[str]]:
    result: dict[tuple[str, Change], list[str]] = {}
    for item in diff.findings:
        result.setdefault((item.rule_id, item.change), []).extend(
            a.value for a in (*item.assets, *item.assets_gone)
        )
    return result


def www_api_old() -> tuple[Assets, Assets]:
    before, after = Assets(), Assets()
    before.sub("www", "192.0.2.1")
    before.sub("old", "192.0.2.9")
    after.sub("www", "192.0.2.2")
    after.sub("new", "192.0.2.1")
    return before, after


# Assets


def test_new_gone_and_changed_assets() -> None:
    before, after = www_api_old()
    diff = run(scan(facts=raw(), assets=after), scan(facts=raw(), assets=before, age_days=7))

    got = assets_by(diff)
    assert got[("subdomain", f"new.{DOMAIN}")] == (Change.NEW, True, None)
    assert got[("subdomain", f"old.{DOMAIN}")] == (Change.GONE, True, None)
    assert got[("ip", "192.0.2.2")] == (Change.NEW, True, None)
    assert got[("ip", "192.0.2.9")] == (Change.GONE, True, None)
    www = next(a for a in diff.assets if a.value == f"www.{DOMAIN}")
    assert www.change is Change.CHANGED
    assert [(c.field, c.before, c.after) for c in www.changes] == [
        ("addresses", ["192.0.2.1"], ["192.0.2.2"])
    ]
    assert diff.summary.counts.assets_new == {"subdomain": 1, "ip": 1}
    assert diff.summary.text_tr.startswith(
        "1 yeni alt alan adı, 1 yeni IP adresi, 2 varlık kayboldu"
    )
    assert diff.summary.text_en.startswith("1 new subdomain, 1 new IP address, 2 assets gone")
    assert diff.scope.differs is False


def test_attribute_changes_only_where_the_scan_looked() -> None:
    before, after = Assets(), Assets()
    cert_old = before.add("cert", "aa" * 32, not_after="2027-01-01T00:00:00+00:00")
    cert_new = after.add("cert", "bb" * 32, not_after="2027-06-01T00:00:00+00:00")
    for assets, cert, code, version in (
        (before, cert_old, 200, "2.4.1"),
        (after, cert_new, 500, "2.4.2"),
    ):
        www = assets.sub(
            "www",
            "192.0.2.1",
            http={"status": code},
            tls={"status": "ok"},
            technologies=[
                {"name": "nginx", "version": version},
                {"name": "nginx", "version": version},
            ],
        )
        assets.link("issued_for", www, cert)
        assets.add("ip", "192.0.2.1", internetdb={"ports": [80] if code == 200 else [80, 8080]})
    # The address was looked up only in the newer scan's InternetDB.
    head_facts = raw(csp=[], web_hosts=[f"www.{DOMAIN}"], tls_hosts=[f"www.{DOMAIN}"])
    head_facts["internetdb"] = {"addresses": [{"ip": "192.0.2.1", "found": True}]}
    base_facts = raw(csp=[], web_hosts=[f"www.{DOMAIN}"], tls_hosts=[f"www.{DOMAIN}"])

    diff = run(
        scan(facts=head_facts, assets=after), scan(facts=base_facts, assets=before, age_days=1)
    )
    www = next(a for a in diff.assets if a.value == f"www.{DOMAIN}")
    assert {c.field: (c.before, c.after) for c in www.changes} == {
        "http_status": (200, 500),
        "technologies": (["nginx 2.4.1"], ["nginx 2.4.2"]),
        "certificate": (["aa" * 32], ["bb" * 32]),
        "certificate_expires": (["2027-01-01T00:00:00+00:00"], ["2027-06-01T00:00:00+00:00"]),
    }
    # Ports: not compared, the older scan did not look the address up.
    assert ("ip", "192.0.2.1") not in assets_by(diff)


def test_names_of_a_failed_source_are_not_comparable() -> None:
    before, after = www_api_old()
    failed = statuses(crtsh=state("failed", errors=["timeout"]))
    diff = run(
        scan(facts=raw(), assets=after, status=failed), scan(facts=raw(), assets=before, age_days=1)
    )

    got = assets_by(diff)
    assert got[("subdomain", f"old.{DOMAIN}")] == (Change.GONE, False, NotComparable.SOURCE_FAILED)
    assert diff.summary.counts.assets_gone == {}
    assert "karşılaştırılamadı" in diff.summary.text_tr
    assert diff.scope.differs is True
    assert [(s.collector, s.base, s.head) for s in diff.scope.sources] == [
        ("crtsh", "done", "failed")
    ]


def test_names_beyond_a_limit_are_not_comparable() -> None:
    before, after = www_api_old()
    diff = run(
        scan(facts=raw(limited=40, host_limit=10), assets=after),
        scan(facts=raw(), assets=before, age_days=1),
    )
    assert assets_by(diff)[("subdomain", f"old.{DOMAIN}")] == (
        Change.GONE,
        False,
        NotComparable.LIMIT,
    )
    assert [(lim.setting, lim.base, lim.head) for lim in diff.scope.limits] == [
        ("HTTP_HOST_LIMIT", 100, 10)
    ]
    assert [c.category for c in diff.scope.coverage] == ["subdomain"]


def test_names_from_a_source_the_old_scan_lacked() -> None:
    before, after = Assets(), Assets()
    after.sub("fresh", sources=("otx",))
    diff = run(
        scan(facts=raw(), assets=after),
        scan(facts=raw(), assets=before, status=statuses("otx"), age_days=1),
    )
    assert assets_by(diff)[("subdomain", f"fresh.{DOMAIN}")] == (
        Change.NEW,
        False,
        NotComparable.SOURCE_MISSING,
    )


def test_low_confidence_names_hidden_unless_asked() -> None:
    before, after = Assets(), Assets()
    after.sub("archive", confidence="low", sources=("wayback",))
    head, base = scan(facts=raw(), assets=after), scan(facts=raw(), assets=before, age_days=1)

    assert run(head, base).assets == []
    assert run(head, base, include_low_confidence=True).assets[0].value == f"archive.{DOMAIN}"


# Findings


def test_findings_new_resolved_and_spread_with_current_rules() -> None:
    hosts = [f"{n}.{DOMAIN}" for n in ("a", "b", "c")]
    before, after = Assets(), Assets()
    for assets in (before, after):
        for host in hosts:
            assets.sub(host.split(".")[0])
    base = scan(facts=raw(csp=hosts[:2], web_hosts=hosts, spf=False), assets=before, age_days=1)
    head = scan(facts=raw(csp=[hosts[0], hosts[2]], web_hosts=hosts, caa=False), assets=after)

    diff = run(head, base)
    got = findings_by(diff)
    assert got[("WEB-901", Change.PERSISTING)] == [hosts[0]]
    assert got[("WEB-901", Change.NEW)] == [hosts[2]]
    assert got[("WEB-901", Change.RESOLVED)] == [hosts[1]]
    assert got[("DNS-901", Change.NEW)] == [DOMAIN]
    assert got[("EMAIL-901", Change.RESOLVED)] == [DOMAIN]

    counts = diff.summary.counts
    assert counts.findings_new.low == 1  # DNS-901; WEB-901 only spread
    assert (counts.finding_assets_added, counts.finding_assets_removed) == (1, 1)
    assert counts.findings_resolved == 1
    assert counts.findings_persisting == 1
    email = next(g for g in diff.grades if g.category == "email")
    assert (email.before, email.after, email.comparable) == ("D", "A", True)
    assert diff.summary.text_tr == (
        "1 yeni bulgu, 1 bulgu düzeldi, DNS notu A → B, E-posta notu D → A."
    )
    assert diff.summary.text_en == (
        "1 new finding, 1 finding resolved, DNS grade A → B, Email grade D → A."
    )
    assert diff.matching == "rules"


def test_new_finding_in_a_high_severity_is_named() -> None:
    diff = run(scan(facts=raw(spf=False)), scan(facts=raw(), age_days=1))
    assert diff.summary.text_tr.startswith("1 yeni bulgu (1 yüksek)")
    assert diff.summary.text_en.startswith("1 new finding (1 high)")


def test_host_not_checked_is_not_resolved() -> None:
    hosts = [f"{n}.{DOMAIN}" for n in ("a", "b")]
    before, after = Assets(), Assets()
    for assets in (before, after):
        for host in hosts:
            assets.sub(host.split(".")[0])
    base = scan(facts=raw(csp=hosts, web_hosts=hosts), assets=before, age_days=1)
    head = scan(facts=raw(csp=hosts[:1], web_hosts=hosts[:1]), assets=after)

    resolved = next(f for f in run(head, base).findings if f.change is Change.RESOLVED)
    assert (resolved.comparable, resolved.reason) == (False, NotComparable.NOT_CHECKED)
    assert [a.value for a in resolved.assets] == [hosts[1]]


def test_resolved_because_the_host_is_gone() -> None:
    hosts = [f"{n}.{DOMAIN}" for n in ("a", "b")]
    before, after = Assets(), Assets()
    before.sub("a")
    before.sub("b")
    after.sub("a")
    base = scan(facts=raw(csp=hosts, web_hosts=hosts), assets=before, age_days=1)
    head = scan(facts=raw(csp=hosts[:1], web_hosts=hosts[:1]), assets=after)

    resolved = next(f for f in run(head, base).findings if f.change is Change.RESOLVED)
    assert resolved.comparable is True
    assert [a.value for a in resolved.assets_gone] == [hosts[1]]


def test_old_scan_without_the_data_a_rule_needs() -> None:
    hosts = [f"a.{DOMAIN}"]
    # Phase 1: no web step at all.
    base = scan(facts=raw(), status=statuses("http", "tls", "tech"), age_days=30)
    head = scan(facts=raw(csp=hosts, web_hosts=hosts))

    diff = run(head, base)
    new = next(f for f in diff.findings if f.rule_id == "WEB-901")
    assert (new.change, new.comparable, new.reason) == (
        Change.NEW,
        False,
        NotComparable.DATA_MISSING,
    )
    assert diff.summary.counts.findings_new.low == 0
    web = next(g for g in diff.grades if g.category == "web")
    assert (web.comparable, web.reason) == (False, NotComparable.SOURCE_MISSING)
    assert (
        diff.summary.text_tr
        == "Karşılaştırılabilen verilerde değişiklik yok; 1 öğe karşılaştırılamadı."
    )


def test_stored_mode_marks_rule_changes() -> None:
    hosts = [f"a.{DOMAIN}"]
    facts = raw(csp=hosts, web_hosts=hosts, caa=False)
    # The base scan stored DNS-901 as medium and no WEB-901: older rules.
    base = scan(facts=facts, stored=[stored("DNS-901", severity=Severity.MEDIUM)], age_days=1)
    head = scan(facts=facts)

    same_rules = run(head, base)
    assert [f.change for f in same_rules.findings] == [Change.PERSISTING, Change.PERSISTING]
    assert same_rules.ruleset.base_matches_stored is False
    assert same_rules.ruleset.head_matches_stored is True

    diff = run(head, base, mode=DiffMode.STORED)
    by_rule = {f.rule_id: f for f in diff.findings}
    assert by_rule["DNS-901"].change is Change.SEVERITY_CHANGED
    assert by_rule["DNS-901"].before_severity is Severity.MEDIUM
    assert by_rule["DNS-901"].note is FindingNote.RULE_UPDATED
    assert (by_rule["WEB-901"].change, by_rule["WEB-901"].note) == (
        Change.NEW,
        FindingNote.NEW_RULE,
    )
    assert diff.matching == "stored_ids"


def test_stored_mode_reports_name_matching() -> None:
    base = scan(facts=raw(caa=False), stored=[stored("DNS-901", by_name=True)], age_days=1)
    head = scan(facts=raw(caa=False))
    assert run(head, base, mode=DiffMode.STORED).matching == "mixed"


def test_changed_collector_method_is_noted() -> None:
    hosts = [f"a.{DOMAIN}"]
    base = scan(facts=raw(csp=[], web_hosts=hosts), age_days=1)
    head = scan(facts=raw(csp=hosts, web_hosts=hosts), status=statuses(http=state(version=2)))
    diff = run(head, base)
    assert diff.scope.method_changed == ["http"]
    assert diff.scope.method_known is True
    assert (
        next(f for f in diff.findings if f.rule_id == "WEB-901").note is FindingNote.METHOD_CHANGED
    )
    web = next(g for g in diff.grades if g.category == "web")
    assert web.comparable is False


def test_unknown_collector_method_adds_a_caveat() -> None:
    base = scan(facts=raw(), status=statuses(version=None), age_days=1)
    head = scan(facts=raw(caa=False))
    diff = run(head, base)
    assert diff.scope.method_known is False
    assert diff.scope.differs is True
    assert (
        next(f for f in diff.findings if f.rule_id == "DNS-901").note is FindingNote.METHOD_UNKNOWN
    )
    assert "toplama yöntemi kayıtlı değil" in diff.summary.text_tr
    assert "collection method" in diff.summary.text_en


def test_no_changes() -> None:
    diff = run(scan(facts=raw()), scan(facts=raw(), age_days=1))
    assert diff.summary.text_tr == "Karşılaştırılabilen verilerde değişiklik yok."
    assert diff.summary.text_en == "No changes in what could be compared."
    assert diff.assets == [] and diff.scope.differs is False


def test_asset_list_is_capped_but_counted() -> None:
    after = Assets()
    for n in range(30):
        after.sub(f"h{n}")
    diff = run(scan(facts=raw(), assets=after), scan(facts=raw(), age_days=1), asset_limit=10)
    assert (len(diff.assets), diff.assets_total, diff.assets_truncated) == (10, 30, True)
    assert diff.summary.counts.assets_new == {"subdomain": 30}


def test_summary_labels_exist_in_both_languages() -> None:
    assert set(CATEGORY["tr"]) == set(CATEGORY["en"]) >= set(CATEGORY_PROBES)
    assert set(_ASSET_TR) == set(_ASSET_EN) == {t.value for t in AssetType}


NOISE = f"25252fwww.{DOMAIN}"


def noise_scans(head_version: int | None, base_version: int | None) -> DiffOut:
    """The old scan kept an archive leftover as a name; the new one dropped it as noise."""
    before, after = Assets(), Assets()
    before.sub("25252fwww", sources=("wayback",))
    head_facts = raw()
    head_facts["subdomain"]["discarded"] = {
        "count": 1,
        "names": [{"name": NOISE, "reason": "encoding_leftover", "related": f"www.{DOMAIN}"}],
    }
    head = scan(
        facts=head_facts,
        assets=after,
        status=statuses(subdomain_dns=state(version=head_version)),
    )
    base = scan(
        facts=raw(),
        assets=before,
        status=statuses(subdomain_dns=state(version=base_version)),
        age_days=1,
    )
    return run(head, base)


def test_name_dropped_by_new_noise_filtering_is_a_method_change() -> None:
    diff = noise_scans(head_version=2, base_version=1)
    got = assets_by(diff)[("subdomain", NOISE)]
    assert got == (Change.GONE, False, NotComparable.METHOD_CHANGED)
    assert diff.summary.counts.assets_gone == {}
    assert diff.scope.method_changed == ["subdomain_dns"]


def test_name_dropped_when_the_old_filtering_is_unknown() -> None:
    diff = noise_scans(head_version=1, base_version=None)
    assert assets_by(diff)[("subdomain", NOISE)] == (
        Change.GONE,
        False,
        NotComparable.METHOD_UNKNOWN,
    )


def test_name_dropped_by_the_same_filtering_is_gone() -> None:
    diff = noise_scans(head_version=1, base_version=1)
    assert assets_by(diff)[("subdomain", NOISE)] == (Change.GONE, True, None)
    assert diff.summary.counts.assets_gone == {"subdomain": 1}


def test_name_the_old_filtering_dropped_is_not_new() -> None:
    before, after = Assets(), Assets()
    after.sub("25252fwww", sources=("wayback",))
    base_facts = raw()
    base_facts["subdomain"]["discarded"] = {
        "count": 1,
        "names": [{"name": NOISE, "reason": "encoding_leftover", "related": None}],
    }
    diff = run(
        scan(facts=raw(), assets=after, status=statuses(subdomain_dns=state(version=3))),
        scan(facts=base_facts, assets=before, age_days=1),
    )
    assert assets_by(diff)[("subdomain", NOISE)] == (
        Change.NEW,
        False,
        NotComparable.METHOD_CHANGED,
    )
