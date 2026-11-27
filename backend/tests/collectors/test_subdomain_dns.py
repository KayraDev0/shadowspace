import asyncio
import itertools
from typing import Any

import pytest

from app.analyzers.risk_engine import evaluate
from app.collectors.base import CollectorRun, Discoveries, RunStatus, run_collector
from app.collectors.subdomain_dns_collector import SubdomainDnsCollector
from app.collectors.subdomain_facts import DEV_WORDS, is_internal_ip, matches_words
from app.core.dns import DnsClient
from app.models.enums import AssetType, RelationType
from tests.conftest import ContextFactory
from tests.fakes import FakeAnswer, FakeResolver, Zone

WILD = "192.0.2.99"


class WildcardResolver(FakeResolver):
    """`*.zone` entries answer for any name directly below `zone` that is not listed."""

    async def resolve(self, qname: str, rdtype: str) -> FakeAnswer:
        if qname not in self.zone:
            parent = qname.partition(".")[2]
            while parent:
                if f"*.{parent}" in self.zone:
                    self.zone[qname] = self.zone[f"*.{parent}"]
                    break
                parent = parent.partition(".")[2]
        return await super().resolve(qname, rdtype)


def discoveries(*names: str, source: str = "crtsh") -> Discoveries:
    found = Discoveries()
    for name in names:
        found.add(f"{name}.example.com", source)
    return found


async def verify(
    make_context: ContextFactory,
    zone: Zone,
    found: Discoveries,
    collector: SubdomainDnsCollector | None = None,
    **kwargs: Any,
) -> CollectorRun:
    counter = itertools.count()
    collector = collector or SubdomainDnsCollector(label=lambda: f"probe{next(counter)}")
    ctx = make_context(discoveries=found, **kwargs)
    client = DnsClient(WildcardResolver(dict(zone)), retries=0)
    object.__setattr__(ctx, "dns", client)
    return await run_collector(collector, ctx)


def attributes(run: CollectorRun) -> dict[str, dict[str, Any]]:
    return {
        a.value.removesuffix(".example.com"): a.attributes
        for a in run.result.assets
        if a.type is AssetType.SUBDOMAIN and a.attributes
    }


def statuses(run: CollectorRun) -> dict[str, str]:
    return {name: item["status"] for name, item in attributes(run).items()}


def edges(run: CollectorRun, kind: RelationType) -> set[tuple[str, str]]:
    return {(r.source.value, r.target.value) for r in run.result.relations if r.type is kind}


async def test_resolved_unresolved_and_cname_chain(make_context: ContextFactory) -> None:
    zone: Zone = {
        "www.example.com": {"A": ["192.0.2.10"], "AAAA": ["2001:db8::10"]},
        "shop.example.com": {"CNAME": ["edge.example.com."], "A": ["198.51.100.7"]},
        "edge.example.com": {"CNAME": ["shop.cdn.example.net."], "A": ["198.51.100.7"]},
        "shop.cdn.example.net": {"A": ["198.51.100.7"]},
        "gone.example.com": {"CNAME": ["dead.example.org."]},
        "empty.example.com": {"TXT": ["x"]},
    }
    run = await verify(make_context, zone, discoveries("www", "shop", "gone", "empty", "missing"))

    assert (run.status, run.result.errors, run.result.warnings) == (RunStatus.DONE, [], [])
    assert statuses(run) == {
        "www": "resolved",
        "shop": "resolved",
        "edge": "resolved",  # only seen as a CNAME target
        "gone": "unresolved",
        "empty": "unresolved",
        "missing": "unresolved",
    }
    found = attributes(run)
    assert found["www"]["aaaa"] == ["2001:db8::10"]
    assert found["shop"]["cname_chain"] == ["edge.example.com", "shop.cdn.example.net"]
    assert found["edge"] == found["edge"] | {
        "sources": ["cname"],
        "cname_chain": ["shop.cdn.example.net"],
    }
    # The dangling CNAME is kept for the takeover check.
    assert found["gone"]["cname_chain"] == ["dead.example.org"]
    assert {
        ("shop.example.com", "edge.example.com"),
        ("edge.example.com", "shop.cdn.example.net"),
        ("gone.example.com", "dead.example.org"),
    } == edges(run, RelationType.CNAME_TO)
    resolves = edges(run, RelationType.RESOLVES_TO)
    assert ("shop.cdn.example.net", "198.51.100.7") in resolves
    assert ("shop.example.com", "198.51.100.7") not in resolves
    external = [a for a in run.result.assets if a.attributes.get("external")]
    assert {(a.type, a.value) for a in external} == {
        (AssetType.DOMAIN, "shop.cdn.example.net"),
        (AssetType.DOMAIN, "dead.example.org"),
    }
    raw = run.result.raw
    assert raw["counts"] == {
        "total": 5,
        "resolved": 2,
        "unresolved": 3,
        "wildcard": 0,
        "unknown": 0,
        "archive_only": 0,
        "suspicious": 0,
    }
    assert raw["wildcard"] == {"enabled": False, "zones": []}
    assert raw["third_party_cname"]["names"] == [
        {"name": "gone.example.com", "target": "dead.example.org"},
        {"name": "shop.example.com", "target": "shop.cdn.example.net"},
    ]
    assert raw["stale_certificates"]["count"] == 3


async def test_address_wildcard_is_marked_not_removed(make_context: ContextFactory) -> None:
    zone: Zone = {
        "*.example.com": {"A": [WILD]},
        "real.example.com": {"A": ["192.0.2.10"]},
        "mixed.example.com": {"A": [WILD, "192.0.2.11"]},
    }
    run = await verify(make_context, zone, discoveries("anything", "real", "mixed", "a.b"))
    assert statuses(run) == {
        "anything": "wildcard",
        "a.b": "wildcard",
        "real": "resolved",
        "mixed": "resolved",
        # Looked up by every investigation.
        "www": "wildcard",
    }
    assert run.result.raw["wildcard"]["enabled"] is True
    assert run.result.raw["wildcard"]["zones"][0] == {
        "zone": "example.com",
        "a": [WILD],
        "aaaa": [],
        "cname": [],
    }


async def test_wildcard_below_the_apex(make_context: ContextFactory) -> None:
    zone: Zone = {
        "*.apps.example.com": {"A": [WILD]},
        "x.apps.example.com": {"A": [WILD]},
        # Same address outside the wildcard zone is a real record.
        "www.example.com": {"A": [WILD]},
    }
    run = await verify(make_context, zone, discoveries("x.apps", "www"))
    assert statuses(run) == {"x.apps": "wildcard", "www": "resolved"}
    assert [z["zone"] for z in run.result.raw["wildcard"]["zones"]] == ["apps.example.com"]


async def test_cname_wildcard_ignores_shared_addresses(make_context: ContextFactory) -> None:
    zone: Zone = {
        "*.example.com": {"CNAME": ["catchall.example.net."], "A": [WILD]},
        "catchall.example.net": {"A": [WILD]},
        "other.example.com": {"CNAME": ["app.example.net."], "A": [WILD]},
        "app.example.net": {"A": [WILD]},
        "plain.example.com": {"A": [WILD]},
    }
    run = await verify(make_context, zone, discoveries("x", "other", "plain"))
    assert statuses(run) == {
        "x": "wildcard",
        "other": "resolved",
        "plain": "resolved",
        "www": "wildcard",
    }


async def test_dns_failure_is_unknown_not_absent(make_context: ContextFactory) -> None:
    zone: Zone = {
        "flaky.example.com": {"CNAME": "TIMEOUT", "A": "TIMEOUT", "AAAA": "TIMEOUT"},
        "www.example.com": {"A": ["192.0.2.10"]},
    }
    run = await verify(make_context, zone, discoveries("flaky", "www"))
    assert attributes(run)["flaky"]["dns_error"] is True
    assert run.result.raw["counts"]["unresolved"] == 0
    assert run.result.raw["counts"]["unknown"] == 1
    assert run.result.raw["stale_certificates"]["count"] == 0
    assert (run.result.errors, run.result.warnings) == ([], ["subdomain_dns_failures|count=1"])


async def test_unreachable_dns_is_an_error(make_context: ContextFactory) -> None:
    run = await verify(make_context, {"*": {}}, discoveries("a", "b"))
    assert run.result.errors == ["subdomain_dns_failures|count=2"]
    assert run.result.raw["wildcard"]["enabled"] is None


async def test_time_budget_keeps_partial_results(make_context: ContextFactory) -> None:
    class Slow(WildcardResolver):
        async def resolve(self, qname: str, rdtype: str) -> FakeAnswer:
            if qname.startswith("zz."):
                await asyncio.sleep(10)
            return await super().resolve(qname, rdtype)

    found = discoveries("aa", "zz")
    ctx = make_context(discoveries=found)
    zone: Zone = {"aa.example.com": {"A": ["192.0.2.10"]}}
    object.__setattr__(ctx, "dns", DnsClient(Slow(zone), retries=0))
    run = await run_collector(SubdomainDnsCollector(budget_s=0.3), ctx)

    assert run.status is RunStatus.DONE
    assert run.result.warnings == ["verification_incomplete|checked=1|total=2"]
    assert statuses(run) == {"aa": "resolved", "zz": "unresolved"}
    assert attributes(run)["zz"]["dns_error"] is True


async def test_www_is_looked_up_even_when_no_source_names_it(
    make_context: ContextFactory,
) -> None:
    run = await verify(make_context, {"www.example.com": {"A": ["192.0.2.10"]}}, Discoveries())
    www = attributes(run)["www"]
    assert (www["sources"], www["status"], www["confidence"]) == (["dns"], "resolved", "high")
    assert [
        (r.source.value, r.target.value)
        for r in run.result.relations
        if r.type is RelationType.HAS_SUBDOMAIN
    ] == [("example.com", "www.example.com")]


async def test_www_of_an_investigated_subdomain_and_of_its_apex(
    make_context: ContextFactory,
) -> None:
    zone: Zone = {
        "www.shop.example.com": {"A": ["192.0.2.10"]},
        "www.example.com": {"A": ["192.0.2.10"]},
    }
    run = await verify(make_context, zone, Discoveries(), domain="shop.example.com")
    assert set(statuses(run)) == {"www", "www.shop"}


async def test_failed_www_lookup_is_a_warning(make_context: ContextFactory) -> None:
    zone: Zone = {"www.example.com": {"CNAME": "TIMEOUT", "A": "TIMEOUT", "AAAA": "TIMEOUT"}}
    run = await verify(make_context, zone, Discoveries())
    assert statuses(run) == {}
    assert run.result.warnings == ["target_dns_failed|name=www.example.com"]


async def test_wildcard_names_carry_what_the_host_selection_needs(
    make_context: ContextFactory,
) -> None:
    found = Discoveries()
    for label in ("shop", "x.apps", "other.org"):
        found.add(f"{label}.example.com", "wayback", archived_urls=7)
    zone: Zone = {"*.example.com": {"A": [WILD]}, "*.apps.example.com": {"A": [WILD]}}
    run = await verify(make_context, zone, found)
    names = attributes(run)
    assert names["shop"]["archived_urls"] == 7
    # `*.apps` answers like `*.example.com`: one wildcard, not two.
    assert names["x.apps"]["wildcard_zone"] == names["shop"]["wildcard_zone"] == "example.com"
    # Another domain glued below the target is never contacted.
    assert [n for n, a in names.items() if a.get("junk_wildcard")] == ["other.org"]
    assert names["other.org"]["confidence"] == "high"


async def test_progress_is_reported(make_context: ContextFactory) -> None:
    reports: list[tuple[dict[str, int], float]] = []

    async def report(stats: dict[str, int], fraction: float) -> None:
        reports.append((stats, fraction))

    zone: Zone = {"www.example.com": {"A": ["192.0.2.10"]}}
    await verify(make_context, zone, discoveries("www", "old"), report=report)
    assert reports[0] == ({"found": 2, "total": 2, "checked": 0, "resolved": 0}, 0.0)
    assert reports[-1] == ({"found": 2, "total": 2, "checked": 2, "resolved": 1}, 1.0)


async def test_nothing_discovered(make_context: ContextFactory) -> None:
    run = await verify(make_context, {}, Discoveries())
    assert (run.status, run.result.errors) == (RunStatus.DONE, [])
    assert run.result.raw["counts"]["total"] == 0


async def test_cap_applies_to_the_combined_names(make_context: ContextFactory) -> None:
    run = await verify(make_context, {}, discoveries("a", "b", "c"), subdomain_max=2)
    assert run.result.raw["counts"]["total"] == 2
    assert run.result.warnings == ["subdomain_limit|limit=2|dropped=1"]
    assert run.result.raw["limited"] == {"selected": 2, "skipped": 1}


async def test_cap_keeps_www_and_multi_source_names(make_context: ContextFactory) -> None:
    found = discoveries("aaa", "bbb", "ccc", "www", source="wayback")
    for source in ("crtsh", "hackertarget"):
        found.add("zzz.example.com", source)
    run = await verify(make_context, {}, found, subdomain_max=3)
    assert {a.value for a in run.result.assets if a.type is AssetType.SUBDOMAIN} == {
        "www.example.com",
        "zzz.example.com",
        "aaa.example.com",
    }
    assert found.over_limit == {"bbb.example.com", "ccc.example.com"}


@pytest.mark.parametrize(
    "ip", ["10.1.2.3", "172.31.0.1", "192.168.1.1", "100.64.0.1", "127.0.0.1", "fd00::1"]
)
def test_internal_addresses(ip: str) -> None:
    assert is_internal_ip(ip)


@pytest.mark.parametrize("ip", ["8.8.8.8", "192.0.2.1", "172.32.0.1", "2001:db8::1", "junk"])
def test_other_addresses_are_not_internal(ip: str) -> None:
    assert not is_internal_ip(ip)


@pytest.mark.parametrize("name", ["dev", "dev2", "api-staging", "app.test", "uat_1"])
def test_development_names(name: str) -> None:
    assert matches_words(f"{name}.example.com", "example.com", DEV_WORDS)


@pytest.mark.parametrize("name", ["developers-blog", "latest", "contest", "www"])
def test_ordinary_names(name: str) -> None:
    assert not matches_words(f"{name}.example.com", "example.com", DEV_WORDS)


def test_words_in_the_domain_itself_do_not_count() -> None:
    assert not matches_words("www.test.example", "test.example", DEV_WORDS)


async def test_only_certificate_names_count_as_stale(make_context: ContextFactory) -> None:
    found = Discoveries()
    for source, labels in {
        "crtsh": ("old1", "old2"),
        "certspotter": ("old2", "old3"),
        # Neither the archive nor other passive sources say there ever was a certificate.
        "wayback": ("old1", *(f"junk{i}" for i in range(30))),
        "hackertarget": ("other",),
    }.items():
        for label in labels:
            found.add(f"{label}.example.com", source)

    run = await verify(make_context, {}, found)

    stale = run.result.raw["stale_certificates"]
    assert stale["count"] == 3
    assert stale["by_source"] == {"certspotter": 2, "crtsh": 2}
    assert stale["names"] == [
        {"name": "old1.example.com", "sources": ["crtsh", "wayback"]},
        {"name": "old2.example.com", "sources": ["certspotter", "crtsh"]},
        {"name": "old3.example.com", "sources": ["certspotter"]},
    ]
    assert "SUBDOMAIN-005" not in {m.rule.id for m in evaluate({"subdomain": run.result.raw})}


async def test_stale_finding_shows_where_the_names_came_from(
    make_context: ContextFactory,
) -> None:
    found = Discoveries()
    for index in range(10):
        found.add(f"old{index}.example.com", "crtsh")

    run = await verify(make_context, {}, found)

    (match,) = (m for m in evaluate({"subdomain": run.result.raw}) if m.rule.id == "SUBDOMAIN-005")
    assert match.evidence["subdomain.stale_certificates.by_source"] == {"crtsh": 10}
    assert match.evidence["subdomain.stale_certificates.names"][0] == {
        "name": "old0.example.com",
        "sources": ["crtsh"],
    }


async def test_archive_only_names_are_counted_apart(make_context: ContextFactory) -> None:
    found = discoveries("www", "gone", source="wayback")
    found.add("cert.example.com", "crtsh")

    run = await verify(make_context, {"www.example.com": {"A": ["192.0.2.10"]}}, found)

    counts = run.result.raw["counts"]
    assert (counts["total"], counts["unresolved"], counts["archive_only"]) == (3, 2, 1)


def _risky_names() -> tuple[Zone, list[str]]:
    """Names that would set off every name-based subdomain rule."""
    dangling = [f"old{i}" for i in range(10)]
    zone: Zone = {
        # The fake resolver does not follow CNAMEs, so the address is repeated here.
        "admin-dev.example.com": {"CNAME": ["app.example.net."], "A": ["10.0.0.5"]},
        "app.example.net": {"A": ["10.0.0.5"]},
    }
    return zone, ["admin-dev", "staging.bing.com", *dangling]


def _name_rules(run: CollectorRun) -> set[str]:
    matches = evaluate({"subdomain": run.result.raw})
    return {m.rule.id for m in matches if m.rule.id != "SUBDOMAIN-001"}


async def test_rules_fire_for_trusted_names(make_context: ContextFactory) -> None:
    zone, labels = _risky_names()
    run = await verify(make_context, zone, discoveries(*labels, source="crtsh"))
    assert _name_rules(run) == {f"SUBDOMAIN-00{n}" for n in (2, 3, 4, 5, 6)}


async def test_low_confidence_names_fire_no_rule(make_context: ContextFactory) -> None:
    # The same names, known only from the archive and without any DNS record.
    _, labels = _risky_names()
    run = await verify(make_context, {}, discoveries(*labels, source="wayback"))

    assert {a["confidence"] for a in attributes(run).values()} == {"low"}
    assert _name_rules(run) == set()
    for key in ("private_ip", "dev", "sensitive", "stale_certificates", "third_party_cname"):
        assert run.result.raw[key]["count"] == 0, key


async def test_archived_name_with_only_a_cname_is_trusted(make_context: ContextFactory) -> None:
    zone: Zone = {"shop.example.com": {"CNAME": ["gone.example.net."]}}

    run = await verify(make_context, zone, discoveries("shop", source="wayback"))

    assert attributes(run)["shop"]["confidence"] == "high"
    assert "suspicious" not in attributes(run)["shop"]
    assert run.result.raw["counts"]["archive_only"] == 0
    assert run.result.raw["third_party_cname"]["names"] == [
        {"name": "shop.example.com", "target": "gone.example.net"}
    ]
    assert _name_rules(run) == {"SUBDOMAIN-006"}


async def test_suspicious_names_fire_no_rule(make_context: ContextFactory) -> None:
    found = discoveries("testing-portal", source="crtsh")
    found.add("esting-portal.example.com", "wayback")
    zone: Zone = {"testing-portal.example.com": {"A": ["192.0.2.10"]}}

    run = await verify(make_context, zone, found)

    assert attributes(run)["esting-portal"]["suspicious"] is True
    assert run.result.raw["dev"]["names"] == ["testing-portal.example.com"]
