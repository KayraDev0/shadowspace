import asyncio

import pytest

from app.collectors.base import MAX_ASSET_VALUE, AssetIn, RunStatus, run_collector
from app.collectors.email_collector import DKIM_SELECTORS, EmailCollector
from app.core.dns import DnsClient
from app.models.enums import AssetType
from tests.conftest import ContextFactory
from tests.fakes import Zone, load_zone


def zone_with(**names: dict[str, list[str] | str]) -> Zone:
    return {"example.com": {"A": ["192.0.2.10"]}, **names}


def apex(*txt: str, **records: list[str]) -> Zone:
    return {"example.com": {"TXT": list(txt), **records}}


async def facts(make_context: ContextFactory, zone: Zone, domain: str = "example.com") -> dict:
    return (await EmailCollector().collect(make_context(domain, zone=zone))).raw


async def test_success(make_context: ContextFactory) -> None:
    result = await EmailCollector().collect(make_context())
    raw = result.raw

    assert result.errors == []
    assert raw["spf"]["all"] == "-all"
    assert (raw["spf"]["lookup_count"], raw["spf"]["lookup_complete"]) == (2, True)
    assert (raw["dmarc"]["valid"], raw["dmarc"]["policy"], raw["dmarc"]["pct"]) == (
        True,
        "reject",
        100,
    )
    assert raw["dmarc"]["rua"] == ["mailto:dmarc@example.com"]
    assert raw["dkim"]["found"] is True
    assert [s["selector"] for s in raw["dkim"]["selectors"]] == ["google", "selector1"]
    assert raw["dkim"]["checked"] == list(DKIM_SELECTORS)
    assert raw["mta_sts"]["present"] and raw["tls_rpt"]["present"]
    assert (raw["spf"]["strict"], raw["dmarc"]["rejects"]) == (True, True)
    assert raw["mx"] == {
        "present": True,
        "null_mx": False,
        "accepts_mail": True,
        "hosts": ["mx1.example.com", "mx2.example.com"],
    }
    assert any(a.attributes.get("purpose") == "dkim" for a in result.assets)


async def test_empty(make_context: ContextFactory) -> None:
    raw = await facts(make_context, zone_with())
    assert raw["spf"]["present"] is False
    assert raw["dmarc"]["present"] is False
    assert raw["dkim"]["found"] is False
    assert raw["mx"] == {"present": False, "null_mx": False, "accepts_mail": False, "hosts": []}
    assert (raw["spf"]["strict"], raw["dmarc"]["rejects"]) == (False, False)
    assert raw["mta_sts"]["present"] is False


async def test_timeouts_are_unknown(make_context: ContextFactory) -> None:
    raw = await facts(make_context, {"*": {}})
    assert raw["spf"]["present"] is None
    assert raw["dmarc"]["present"] is None
    assert raw["dkim"]["found"] is None
    assert raw["mx"]["accepts_mail"] is None
    assert (raw["spf"]["strict"], raw["dmarc"]["rejects"]) == (None, None)


async def test_nonexistent_domain_claims_nothing(make_context: ContextFactory) -> None:
    result = await EmailCollector().collect(make_context(zone={}))
    assert result.raw["spf"] == {} and result.raw["dmarc"] == {}
    assert result.errors == ["domain_not_found"]


async def test_unreadable_spf_redirect_is_unknown(make_context: ContextFactory) -> None:
    zone = apex("v=spf1 redirect=_spf.example.com")
    zone["_spf.example.com"] = {"TXT": "TIMEOUT"}
    assert (await facts(make_context, zone))["spf"]["strict"] is None


async def test_null_mx(make_context: ContextFactory) -> None:
    raw = await facts(make_context, apex("v=spf1 -all", MX=["0 ."]))
    assert raw["mx"] == {"present": True, "null_mx": True, "accepts_mail": False, "hosts": []}


@pytest.mark.parametrize(
    ("record", "expected"),
    [
        ("v=spf1 +all", "+all"),
        ("v=spf1 all", "+all"),
        ("v=spf1 ?all", "?all"),
        ("v=spf1 ~all", "~all"),
        ("V=SPF1 -ALL", "-all"),
        ("v=spf1 ip4:192.0.2.1", None),
    ],
)
async def test_spf_all(make_context: ContextFactory, record: str, expected: str | None) -> None:
    assert (await facts(make_context, apex(record)))["spf"]["all"] == expected


async def test_multiple_spf_records(make_context: ContextFactory) -> None:
    spf = (await facts(make_context, apex("v=spf1 -all", "v=spf1 +all")))["spf"]
    assert (spf["record_count"], spf["all"], spf["lookup_count"]) == (2, None, None)


async def test_unrelated_txt_is_not_spf(make_context: ContextFactory) -> None:
    assert (await facts(make_context, apex("v=spf10 -all")))["spf"]["present"] is False


async def test_spf_lookups_count_nested_includes(make_context: ContextFactory) -> None:
    zone = apex("v=spf1 a mx ptr exists:x.example.com include:a.example.com -all")
    zone["a.example.com"] = {"TXT": ["v=spf1 a:h.example.com mx/24 a/24 include:b.example.com"]}
    zone["b.example.com"] = {"TXT": ["v=spf1 a mx a mx -all"]}
    spf = (await facts(make_context, zone))["spf"]
    assert (spf["lookup_count"], spf["lookup_complete"]) == (13, True)


async def test_spf_redirect_supplies_all(make_context: ContextFactory) -> None:
    zone = apex("v=spf1 redirect=_spf.example.com")
    zone["_spf.example.com"] = {"TXT": ["v=spf1 mx ~all"]}
    spf = (await facts(make_context, zone))["spf"]
    assert (spf["all"], spf["lookup_count"]) == ("~all", 2)


async def test_spf_include_loop_terminates(make_context: ContextFactory) -> None:
    spf = (await facts(make_context, apex("v=spf1 include:example.com -all")))["spf"]
    assert (spf["lookup_count"], spf["lookup_complete"]) == (1, False)


async def test_spf_branching_loop_is_bounded(make_context: ContextFactory) -> None:
    zone = apex("v=spf1 " + "include:a.example.com " * 8)
    zone["a.example.com"] = {"TXT": ["v=spf1 " + "include:b.example.com " * 8]}
    zone["b.example.com"] = {"TXT": ["v=spf1 " + "include:c.example.com " * 8]}
    zone["c.example.com"] = {"TXT": ["v=spf1 a"]}
    ctx = make_context(zone=zone)
    spf = (await asyncio.wait_for(EmailCollector().collect(ctx), 2)).raw["spf"]
    assert spf["lookup_count"] > 10
    assert spf["lookup_complete"] is False


async def test_dmarc_falls_back_to_organizational_domain(make_context: ContextFactory) -> None:
    zone = {
        "shop.example.com": {"A": ["192.0.2.20"]},
        "_dmarc.example.com": {"TXT": ["v=DMARC1; p=reject; sp=none"]},
    }
    dmarc = (await facts(make_context, zone, "shop.example.com"))["dmarc"]
    assert (dmarc["inherited"], dmarc["found_at"], dmarc["policy"], dmarc["p"]) == (
        True,
        "_dmarc.example.com",
        "none",
        "reject",
    )


@pytest.mark.parametrize(
    "records", [["v=DMARC1; p=bogus"], ["v=DMARC1; p=none", "v=DMARC1; p=reject"]]
)
async def test_invalid_dmarc(make_context: ContextFactory, records: list[str]) -> None:
    zone = zone_with(**{"_dmarc.example.com": {"TXT": records}})
    dmarc = (await facts(make_context, zone))["dmarc"]
    assert (dmarc["present"], dmarc["valid"], dmarc["policy"]) == (True, False, None)


async def test_dkim_revoked_and_wildcard_records(make_context: ContextFactory) -> None:
    zone = zone_with(
        **{
            "k1._domainkey.example.com": {"TXT": ["v=DKIM1; p="]},
            "k2._domainkey.example.com": {"TXT": ["v=spf1 -all"]},
            "s1._domainkey.example.com": {"TXT": ["v=DMARC1; p=none"]},
        }
    )
    dkim = (await facts(make_context, zone))["dkim"]
    assert dkim["found"] is False
    assert [(s["selector"], s["revoked"]) for s in dkim["selectors"]] == [("k1", True)]


async def test_dkim_partial_failure_is_unknown(make_context: ContextFactory) -> None:
    zone = zone_with(**{"google._domainkey.example.com": {"TXT": "TIMEOUT"}})
    assert (await facts(make_context, zone))["dkim"]["found"] is None


async def test_collector_timeout(make_context: ContextFactory) -> None:
    class HangingResolver:
        async def resolve(self, qname: str, rdtype: str) -> None:
            await asyncio.sleep(5)

    ctx = make_context(zone=load_zone())
    object.__setattr__(ctx, "dns", DnsClient(HangingResolver()))
    collector = EmailCollector()
    collector.timeout_s = 0.05  # type: ignore[misc]
    run = await run_collector(collector, ctx)
    assert run.status is RunStatus.ERROR


def test_long_and_dirty_asset_values_are_sanitized() -> None:
    asset = AssetIn(type=AssetType.TXT, value="x\x00" * 3000)
    assert "\x00" not in asset.value
    assert len(asset.value) <= MAX_ASSET_VALUE
    assert AssetIn(type=AssetType.NS, value="*.NS1.Example.COM.").value == "ns1.example.com"
