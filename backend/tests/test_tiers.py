import asyncio

import httpx
import pytest
import respx

from app.collectors.base import (
    BaseCollector,
    CollectorResult,
    InvestigationContext,
    RunStatus,
    run_collector,
)
from app.collectors.dag import run_collectors
from app.collectors.http_collector import Observation
from app.collectors.internetdb_collector import API_URL as INTERNETDB_URL
from app.collectors.page_signals import PageSignals
from app.collectors.targets_collector import Host
from app.core.config import Settings
from app.core.dns import DnsClient
from app.core.http import HttpClient
from app.core.tiers import (
    PassiveViolationError,
    TierNotAllowedError,
    ensure_collector_allowed,
    passive_scope,
)
from app.core.whois import WhoisError
from app.models.enums import AssetType
from app.services.registry import build_collectors
from tests.conftest import RDAP_EXAMPLE, ContextFactory
from tests.fakes import FakeResolver, FakeWhois, fixture_text
from tests.sources import mock_sources

PASSIVE_COLLECTORS = [c for c in build_collectors() if c.tier == 0]
ANALYZERS = {"tech"}
TARGET_IP = "93.184.215.14"


def _upstream() -> dict[str, CollectorResult]:
    """Results of earlier steps, naming the target so a leak would show."""
    host = Host("www.example.com", AssetType.SUBDOMAIN, (TARGET_IP,))
    page = Observation(
        "https://www.example.com/",
        host.name,
        200,
        httpx.Headers({"Server": "nginx"}),
        PageSignals(),
        "",
    )
    return {
        "targets": CollectorResult(
            artifacts={"hosts": (host,), "addresses": {TARGET_IP: (host.name,)}}
        ),
        "http": CollectorResult(artifacts={"observations": (page,)}),
        "internetdb": CollectorResult(
            raw={
                "addresses": [
                    {
                        "ip": TARGET_IP,
                        "hosts": [host.name],
                        "host_count": 1,
                        "found": True,
                        "cpes": ["cpe:/a:php:php:7.1.26"],
                    }
                ]
            }
        ),
    }


def test_every_subdomain_source_is_passive() -> None:
    sources = {c.name for c in build_collectors() if c.provides_discoveries}
    assert sources == {"crtsh", "certspotter", "wayback", "otx", "hackertarget", "subfinder"}
    assert sources <= {c.name for c in PASSIVE_COLLECTORS}


def assert_not_target(hosts: list[str], target: str) -> None:
    for host in hosts:
        assert host != target and not host.endswith(f".{target}"), host


@pytest.mark.parametrize("collector", PASSIVE_COLLECTORS, ids=lambda c: c.name)
@pytest.mark.parametrize("rdap_works", [True, False])
async def test_passive_collectors_never_contact_the_target(
    collector: BaseCollector,
    rdap_works: bool,
    make_context: ContextFactory,
    rdap_routes: respx.MockRouter,
) -> None:
    if not rdap_works:
        rdap_routes.get(RDAP_EXAMPLE).mock(return_value=httpx.Response(500))
    whois = FakeWhois(
        {
            ("whois.iana.org", "com"): fixture_text("whois/iana_com.txt"),
            ("whois.registry.test", "example.com"): fixture_text("whois/example.com.txt"),
        }
    )
    mock_sources(rdap_routes)
    rdap_routes.get(url__startswith=INTERNETDB_URL).respond(
        404, json={"detail": "No information available"}
    )
    resolver = FakeResolver({})
    ctx = make_context(whois=whois)
    object.__setattr__(ctx, "dns", DnsClient(resolver, retries=0))
    ctx.results.update(_upstream())
    run = await run_collector(collector, ctx)

    # A raw socket or resolver call to anything non-local fails inside the collector.
    if collector.name == "subfinder":
        assert run.status is RunStatus.SKIPPED  # test_subfinder.py covers the command
        return
    assert run.status is RunStatus.DONE, run.result.errors
    if collector.name != "rdap":
        assert (run.result.errors, run.result.warnings) == ([], [])
    if collector.name == "asn":
        # DNS only, and only to the third-party ASN service.
        assert not rdap_routes.calls
        assert resolver.queries
        for name, rdtype in resolver.queries:
            assert rdtype == "TXT" and name.endswith(".asn.cymru.com"), name
        return
    assert resolver.queries == []
    if collector.name in ANALYZERS:
        assert not rdap_routes.calls  # analyzers make no requests at all
        return
    assert rdap_routes.calls
    assert_not_target([call.request.url.host for call in rdap_routes.calls], "example.com")
    assert_not_target([server for server, _ in whois.queries], "example.com")


class RoguePassiveCollector(BaseCollector):
    name = "rogue"
    tier = 0

    def __init__(self, action: str) -> None:
        self.action = action

    async def collect(self, ctx: InvestigationContext) -> CollectorResult:
        if self.action == "http":
            await ctx.http.get(f"https://{ctx.target.fqdn}/")
        elif self.action == "dns":
            await ctx.dns.query(ctx.target.fqdn, "A")
        elif self.action == "whois":
            await ctx.whois.query(f"whois.{ctx.target.fqdn}", ctx.target.fqdn)
        else:
            await asyncio.open_connection("93.184.215.14", 443)
        return CollectorResult()


@pytest.mark.parametrize("action", ["http", "dns", "whois", "socket"])
async def test_rogue_passive_collector_fails(action: str, make_context: ContextFactory) -> None:
    with respx.mock(assert_all_called=False) as router:
        route = router.route().mock(return_value=httpx.Response(200))
        run = await run_collector(RoguePassiveCollector(action), make_context())
    assert run.status is RunStatus.ERROR
    assert not route.called


async def test_whois_referral_to_the_target_is_refused(make_context: ContextFactory) -> None:
    whois = FakeWhois({("whois.iana.org", "com"): "refer: whois.example.com\n"})
    with passive_scope("example.com"), pytest.raises(PassiveViolationError):
        await whois.client.lookup("example.com")
    assert whois.queries == [("whois.iana.org", "com")]


@pytest.mark.parametrize("referral", ["127.0.0.1", "localhost", "host/../x"])
async def test_whois_rejects_invalid_referrals(referral: str) -> None:
    whois = FakeWhois({("whois.iana.org", "com"): f"refer: {referral}\n"})
    with pytest.raises(WhoisError):
        await whois.client.lookup("example.com")


async def test_tier_limit_skips_collectors(make_context: ContextFactory) -> None:
    light = [c for c in build_collectors() if c.tier == 1]
    runs = await run_collectors(light, make_context(allowed_tier=0), asyncio.Semaphore(2))
    assert {"dns", "email", "subdomain_dns", "targets"} <= {r.name for r in runs}
    assert {r.status for r in runs} == {RunStatus.SKIPPED}


@pytest.mark.parametrize(("tier", "allowed"), [(0, 0), (0, 1), (1, 1)])
def test_allowed(tier: int, allowed: int) -> None:
    ensure_collector_allowed(tier, allowed_tier=allowed)


@pytest.mark.parametrize(
    ("tier", "allowed", "verified"), [(1, 0, False), (2, 1, True), (2, 2, False)]
)
def test_denied(tier: int, allowed: int, verified: bool) -> None:
    with pytest.raises(TierNotAllowedError):
        ensure_collector_allowed(tier, allowed_tier=allowed, ownership_verified=verified)


@pytest.mark.parametrize("url", ["https://example.com/", "https://www.EXAMPLE.com./x"])
async def test_passive_scope_blocks_http_to_target(url: str) -> None:
    client = HttpClient(Settings())
    try:
        with passive_scope("example.com"), pytest.raises(PassiveViolationError):
            await client.get(url)
    finally:
        await client.aclose()


async def test_passive_scope_blocks_dns() -> None:
    class Unused:
        async def resolve(self, qname: str, rdtype: str) -> None:
            raise AssertionError("must not be called")

    with passive_scope("example.com"), pytest.raises(PassiveViolationError):
        await DnsClient(Unused()).query("example.com", "A")
