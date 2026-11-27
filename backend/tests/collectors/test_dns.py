from app.collectors.base import RunStatus, run_collector
from app.collectors.dns_collector import DnsCollector
from app.models.enums import AssetType, RelationType
from tests.conftest import ContextFactory
from tests.fakes import load_zone


async def test_success(make_context: ContextFactory) -> None:
    result = await DnsCollector().collect(make_context())

    assert result.errors == []
    assert result.raw["exists"] is True
    assert result.raw["resolves"] is True
    assert result.raw["dnssec"]["enabled"] is True
    assert result.raw["caa"] == {
        "present": True,
        "found_at": "example.com",
        "records": ['0 issue "ca.example.net"'],
    }
    values = {(a.type, a.value) for a in result.assets}
    assert (AssetType.IP, "192.0.2.10") in values
    assert (AssetType.MX, "mx1.example.com") in values
    assert (AssetType.NS, "ns2.example.com") in values
    assert (AssetType.TXT, "site-verification=example") in values
    assert {r.type for r in result.relations} == {
        RelationType.RESOLVES_TO,
        RelationType.MX_OF,
        RelationType.NS_OF,
        RelationType.TXT_OF,
    }


async def test_every_asset_but_the_root_is_connected(make_context: ContextFactory) -> None:
    result = await DnsCollector().collect(make_context())
    connected = {r.source for r in result.relations} | {r.target for r in result.relations}
    assert all(asset.ref in connected for asset in result.assets)


async def test_subdomain_inherits_caa_and_uses_apex_dnssec(make_context: ContextFactory) -> None:
    zone = {**load_zone(), "shop.example.com": {"A": ["192.0.2.20"]}}
    result = await DnsCollector().collect(make_context("shop.example.com", zone=zone))
    assert result.raw["caa"]["found_at"] == "example.com"
    assert result.raw["dnssec"]["enabled"] is True


async def test_empty_zone_reports_absence(make_context: ContextFactory) -> None:
    zone = {"example.com": {"A": ["192.0.2.10"]}}
    result = await DnsCollector().collect(make_context(zone=zone))
    assert result.raw["caa"]["present"] is False
    assert result.raw["dnssec"]["enabled"] is False


async def test_nonexistent_domain_makes_no_absence_claims(make_context: ContextFactory) -> None:
    result = await DnsCollector().collect(make_context(zone={}))
    assert result.raw["exists"] is False
    assert result.raw["caa"]["present"] is None
    assert result.raw["dnssec"]["enabled"] is None
    assert result.errors == []


async def test_timeouts_are_unknown_not_missing(make_context: ContextFactory) -> None:
    result = await DnsCollector().collect(make_context(zone={"*": {}}))
    assert result.raw["exists"] is None
    assert result.raw["caa"]["present"] is None
    assert result.raw["dnssec"]["enabled"] is None
    assert result.errors


async def test_malformed_resolver_data_is_isolated(make_context: ContextFactory) -> None:
    zone = {"example.com": {"A": ["192.0.2.10"], "MX": ["not an mx record"]}}
    run = await run_collector(DnsCollector(), make_context(zone=zone))
    assert run.status is RunStatus.DONE
    assert run.result.errors == ["dns_lookup_failed|record=MX|reason=SyntaxError"]
    assert run.result.raw["records"]["A"]["values"] == ["192.0.2.10"]
