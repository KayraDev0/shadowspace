import json

import pytest

from app.collectors.asn_collector import AsnCollector, origin_query, providers
from app.collectors.base import CollectorResult, CollectorRun, RunStatus, run_collector
from app.core.dns import DnsClient
from app.core.tiers import PassiveViolationError, passive_scope
from app.models.enums import AssetType, RelationType
from tests.conftest import ContextFactory
from tests.fakes import FakeResolver, Zone, fixture_text

CDN_IP = "93.184.215.14"
PLAIN_IP = "93.184.215.15"
RECORDS: Zone = json.loads(fixture_text("asn/records.json"))


async def collect(
    make_context: ContextFactory, addresses: dict[str, tuple[str, ...]], zone: Zone = RECORDS
) -> CollectorRun:
    ctx = make_context(zone=zone)
    ctx.results["targets"] = CollectorResult(artifacts={"addresses": addresses})
    return await run_collector(AsnCollector(), ctx)


async def test_networks_providers_and_exposed_origin(make_context: ContextFactory) -> None:
    run = await collect(
        make_context,
        {CDN_IP: ("www.example.com",), PLAIN_IP: ("direct.example.com",)},
    )

    assert run.status is RunStatus.DONE
    assert (run.result.errors, run.result.warnings) == ([], [])
    cdn, plain = run.result.raw["addresses"]
    assert (cdn["asn"], cdn["provider"], cdn["provider_kind"]) == (13335, "Cloudflare", "cdn")
    assert cdn["organization"] == "CLOUDFLARENET - Cloudflare, Inc., US"
    # The most specific prefix, and the first of several origin systems.
    assert (plain["asn"], plain["country"], plain["provider"]) == (64501, "NL", None)
    assert run.result.raw["cdn_hosts"] == ["www.example.com"]
    assert run.result.raw["exposed_origin"]["names"] == [
        {
            "host": "direct.example.com",
            "ip": PLAIN_IP,
            "asn": 64501,
            "organization": "EXAMPLE-NET - Example Hosting, NL",
        }
    ]
    assert {a.value for a in run.result.assets if a.type is AssetType.ASN} == {
        "AS13335",
        "AS64501",
    }
    assert {(r.source.value, r.type, r.target.value) for r in run.result.relations} == {
        (CDN_IP, RelationType.ANNOUNCED_BY, "AS13335"),
        (PLAIN_IP, RelationType.ANNOUNCED_BY, "AS64501"),
    }


async def test_without_any_cdn_nothing_is_exposed(make_context: ContextFactory) -> None:
    run = await collect(make_context, {PLAIN_IP: ("direct.example.com",)})
    assert run.result.raw["exposed_origin"]["count"] == 0


async def test_unrouted_address(make_context: ContextFactory) -> None:
    run = await collect(make_context, {CDN_IP: ("www.example.com",)}, zone={})
    assert run.status is RunStatus.DONE
    assert (run.result.raw["checked"], run.result.errors) == (None, [])


async def test_timeout(make_context: ContextFactory) -> None:
    run = await collect(make_context, {CDN_IP: ("www.example.com",)}, zone={"*": {}})
    assert run.result.errors == ["asn_failures|count=1"]


@pytest.mark.parametrize("record", ["", "garbage", "x | y | z", "13335 | no-prefix | US"])
async def test_broken_records(record: str, make_context: ContextFactory) -> None:
    zone: Zone = {origin_query(CDN_IP): {"TXT": [record]}}
    run = await collect(make_context, {CDN_IP: ("www.example.com",)}, zone=zone)
    assert run.status is RunStatus.DONE
    assert run.result.raw["addresses"] == []


@pytest.mark.parametrize(("address", "limit"), [(CDN_IP, 3), (PLAIN_IP, 1)])
async def test_only_provider_addresses_get_more_connections(
    make_context: ContextFactory, address: str, limit: int
) -> None:
    ctx = make_context(zone=RECORDS)
    ctx.results["targets"] = CollectorResult(artifacts={"addresses": {address: ("a",)}})
    await run_collector(AsnCollector(), ctx)
    assert ctx.gate.limit(address) == limit
    held = [await ctx.gate.acquire(address) for _ in range(limit)]
    assert held[0].locked()


def test_query_names() -> None:
    assert origin_query("93.184.215.14") == "14.215.184.93.origin.asn.cymru.com"
    v6 = origin_query("2001:db8::1")
    assert v6.startswith("1.0.0.0.") and v6.endswith("8.b.d.0.1.0.0.2.origin6.asn.cymru.com")
    assert v6.count(".") == 32 + 3


def test_provider_data_covers_the_required_names() -> None:
    names = {p.name for p in providers().values()}
    assert names == {"Cloudflare", "Akamai", "Fastly", "AWS", "Azure", "Google Cloud"}


@pytest.mark.parametrize(
    "name",
    [
        "14.215.184.93.origin.asn.cymru.com",
        "1.0.origin6.asn.cymru.com",
        "AS13335.asn.cymru.com.",
    ],
)
async def test_passive_scope_allows_only_these_txt_queries(name: str) -> None:
    resolver = FakeResolver({})
    with passive_scope("example.com"):
        await DnsClient(resolver, retries=0).query(name, "TXT")
    assert len(resolver.queries) == 1


@pytest.mark.parametrize(
    ("name", "rdtype", "target"),
    [
        ("14.215.184.93.origin.asn.cymru.com", "A", "example.com"),
        ("AS13335.asn.cymru.com", "ANY", "example.com"),
        ("asn.cymru.com", "TXT", "example.com"),
        ("cymru.com", "TXT", "example.com"),
        ("peer.cymru.com", "TXT", "example.com"),
        ("asn.cymru.com.example.com", "TXT", "example.com"),
        ("evilasn.cymru.com", "TXT", "example.com"),
        ("example.com", "TXT", "example.com"),
        # The investigated domain owns the zone: the exception does not apply.
        ("AS13335.asn.cymru.com", "TXT", "cymru.com"),
    ],
)
async def test_passive_scope_refuses_every_other_query(name: str, rdtype: str, target: str) -> None:
    resolver = FakeResolver({})
    with passive_scope(target), pytest.raises(PassiveViolationError):
        await DnsClient(resolver, retries=0).query(name, rdtype)
    assert resolver.queries == []
