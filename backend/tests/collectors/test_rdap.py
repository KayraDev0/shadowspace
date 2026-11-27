import asyncio

import httpx
import pytest
import respx

from app.collectors.base import RunStatus, run_collector
from app.collectors.rdap_collector import RdapCollector
from app.collectors.registration import parse_date, parse_whois
from app.models.enums import AssetType, RelationType
from tests.conftest import BOOTSTRAP, RDAP_EXAMPLE, ContextFactory
from tests.fakes import FakeWhois, fixture_text


def com_whois(body: str = "whois/example.com.txt") -> FakeWhois:
    return FakeWhois(
        {
            ("whois.iana.org", "com"): fixture_text("whois/iana_com.txt"),
            ("whois.registry.test", "example.com"): fixture_text(body),
        }
    )


async def test_rdap_success(make_context: ContextFactory, rdap_routes: respx.MockRouter) -> None:
    whois = FakeWhois()
    result = await RdapCollector().collect(make_context(whois=whois))

    facts = result.raw
    assert (facts["source"], facts["found"], result.errors) == ("rdap", True, [])
    assert facts["registrar"] == "Example Registrar, Inc."
    assert facts["registrar_iana_id"] == "9999"
    assert facts["days_until_expiry"] == 260
    assert facts["age_days"] > 11000
    assert facts["nameservers"] == ["ns1.example.com", "ns2.example.com"]
    assert facts["delegation_signed"] is True
    assert facts["registrant"] == {
        "name": "redacted",
        "organization": "Example Organization",
        "email": "redacted",
        "country": "US",
    }
    assert "registrant.name" in facts["redacted_fields"]
    assert {a.value for a in result.assets if a.type is AssetType.NS} == set(facts["nameservers"])
    assert all(r.type is RelationType.NS_OF for r in result.relations)
    assert whois.queries == []


async def test_subdomain_queries_the_registrable_domain(
    make_context: ContextFactory, rdap_routes: respx.MockRouter
) -> None:
    result = await RdapCollector().collect(make_context("shop.example.com"))
    assert result.raw["registrable_domain"] == "example.com"
    assert any(r.type is RelationType.HAS_SUBDOMAIN for r in result.relations)


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(500),
        httpx.Response(200, text="<html>not json</html>"),
        httpx.Response(200, json={}),
        httpx.ConnectTimeout("slow"),
    ],
)
async def test_falls_back_to_whois(
    make_context: ContextFactory,
    rdap_routes: respx.MockRouter,
    response: httpx.Response | Exception,
) -> None:
    route = rdap_routes.get(RDAP_EXAMPLE)
    if isinstance(response, Exception):
        route.mock(side_effect=response)
    else:
        route.mock(return_value=response)
    whois = com_whois()
    result = await RdapCollector().collect(make_context(whois=whois))

    assert (result.raw["source"], result.raw["found"]) == ("whois", True)
    assert result.raw["registrar"] == "Example Registrar, Inc."
    assert result.raw["statuses"] == ["clientTransferProhibited"]
    assert result.raw["registrant"]["name"] == "redacted"
    assert result.errors and result.errors[0].startswith("rdap_failed|")
    assert whois.queries == [("whois.iana.org", "com"), ("whois.registry.test", "example.com")]


# The fixture is an anonymized capture of a real whois.trabis.gov.tr reply.
async def test_com_tr_follows_the_iana_referral(
    make_context: ContextFactory, rdap_routes: respx.MockRouter
) -> None:
    whois = FakeWhois(
        {
            ("whois.iana.org", "tr"): fixture_text("whois/iana_tr.txt"),
            ("whois.trabis.test", "example.com.tr"): fixture_text("whois/example.com.tr.txt"),
        }
    )
    result = await RdapCollector().collect(make_context("www.example.com.tr", whois=whois, zone={}))

    facts = result.raw
    assert (facts["source"], facts["found"], result.errors) == ("whois", True, [])
    assert facts["registrar"] == "Example Kayit Kurulusu A.S."
    assert facts["created_at"].startswith("2001-08-23")
    assert facts["expires_at"].startswith("2026-12-20")
    assert facts["days_until_expiry"] == 24
    assert facts["nameservers"] == ["ns1.example.com.tr", "ns2.example.com.tr"]
    assert facts["statuses"] == ["Active"]
    assert facts["updated_at"] is None  # "Last Update Time" is about the reply, not the domain
    assert facts["registrant"]["name"] == "redacted"
    assert whois.queries[-1] == ("whois.trabis.test", "example.com.tr")


@pytest.mark.parametrize(
    ("first_line", "expected"),
    [
        ("Hidden upon user request", "redacted"),
        ("Example Teknoloji A.S.", "Example Teknoloji A.S."),
    ],
)
def test_trabis_registrant_block(first_line: str, expected: str) -> None:
    text = fixture_text("whois/example.com.tr.txt").replace("REDACTED", first_line, 1)
    record = parse_whois(text)
    assert record.registrant["name"] == expected
    assert record.registrar == "Example Kayit Kurulusu A.S."


async def test_unregistered_domain(
    make_context: ContextFactory, rdap_routes: respx.MockRouter
) -> None:
    rdap_routes.get(RDAP_EXAMPLE).mock(return_value=httpx.Response(404))
    result = await RdapCollector().collect(make_context(whois=com_whois("whois/not_found.txt")))
    assert (result.raw["found"], result.raw["days_until_expiry"]) == (False, None)


async def test_everything_unreachable_is_unknown_not_an_exception(
    make_context: ContextFactory, rdap_routes: respx.MockRouter
) -> None:
    rdap_routes.get(BOOTSTRAP).mock(side_effect=httpx.ConnectError("down"))
    result = await RdapCollector().collect(make_context())
    assert result.raw["found"] is None
    assert [e.split("|")[0] for e in result.errors] == ["rdap_failed", "whois_failed"]
    assert result.assets


async def test_collector_timeout(
    make_context: ContextFactory, rdap_routes: respx.MockRouter
) -> None:
    async def hang(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(5)
        return httpx.Response(200)

    rdap_routes.get(BOOTSTRAP).mock(side_effect=hang)
    collector = RdapCollector()
    collector.timeout_s = 0.05  # type: ignore[misc]
    run = await run_collector(collector, make_context())
    assert run.status is RunStatus.ERROR
    assert run.result.errors[0].startswith("timeout|seconds=")


@pytest.mark.parametrize(
    "text", ["2001-Aug-23.", "23-Aug-2001", "2001.08.23", "23.08.2001", "2001-08-23T00:00:00Z"]
)
def test_parse_date_formats(text: str) -> None:
    parsed = parse_date(text)
    assert parsed is not None
    assert (parsed.year, parsed.month, parsed.day) == (2001, 8, 23)
