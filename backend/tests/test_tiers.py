import asyncio
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

import httpx
import pytest
import respx
from sqlalchemy import func, select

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
from app.core.tier2 import AuthoritativeLocator
from app.core.tiers import (
    PassiveViolationError,
    Tier2Grant,
    Tier2ScopeError,
    TierNotAllowedError,
    active_scope,
    ensure_active_name_allowed,
    ensure_collector_allowed,
    passive_scope,
)
from app.core.validation import validate_domain
from app.core.whois import WhoisError
from app.main import create_app
from app.models import Investigation
from app.models.enums import AssetType
from app.services import tier2_audit
from app.services.context import context_factory
from app.services.investigation_runner import initial_collector_status
from app.services.registry import build_collectors
from tests.conftest import NOW, RDAP_EXAMPLE, ContextFactory
from tests.fakes import FakeResolver, FakeWhois, fixture_text
from tests.sources import mock_sources
from tests.tier2_fixtures import Tier2Env
from tests.tier2_helpers import grant as tier2_grant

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


def test_every_subdomain_source_is_passive_or_tier_2() -> None:
    sources = {c.name: c.tier for c in build_collectors() if c.provides_discoveries}
    passive = {"crtsh", "certspotter", "wayback", "otx", "hackertarget", "subfinder"}
    assert {name for name, tier in sources.items() if tier < 2} == passive
    assert passive <= {c.name for c in PASSIVE_COLLECTORS}
    assert {name for name, tier in sources.items() if tier == 2} == {
        "dns_bruteforce",
        "axfr",
        "permutation",
    }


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


@pytest.mark.parametrize(("tier", "allowed"), [(1, 0), (2, 1), (2, 2)])
def test_denied_without_a_grant(tier: int, allowed: int) -> None:
    with pytest.raises(TierNotAllowedError):
        ensure_collector_allowed(tier, allowed_tier=allowed, target="example.com", now=NOW)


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


# Tier 2: it must not run without a valid, re-checked verification covering the target.


def _grant(domain: str = "example.com", **changes: Any) -> Tier2Grant:
    return replace(tier2_grant(domain), **changes)


def test_tier2_runs_only_with_a_grant_covering_the_target() -> None:
    now = datetime.now(UTC)
    ensure_collector_allowed(2, allowed_tier=2, grant=_grant(), target="a.example.com", now=now)
    with pytest.raises(TierNotAllowedError, match="verified domain ownership"):
        ensure_collector_allowed(2, allowed_tier=2, grant=None, target="example.com", now=now)
    with pytest.raises(TierNotAllowedError, match="exceeds"):
        ensure_collector_allowed(2, allowed_tier=1, grant=_grant(), target="example.com", now=now)


def test_tier2_refuses_an_expired_grant() -> None:
    now = datetime.now(UTC)
    expired = _grant(expires_at=now - timedelta(seconds=1))
    with pytest.raises(TierNotAllowedError, match="expired"):
        ensure_collector_allowed(2, allowed_tier=2, grant=expired, target="example.com", now=now)


@pytest.mark.parametrize("target", ["example.com", "other.example.com", "notsub.example.com"])
def test_tier2_refuses_names_outside_a_verified_subdomain(target: str) -> None:
    with pytest.raises(TierNotAllowedError, match="outside"):
        ensure_collector_allowed(
            2, allowed_tier=2, grant=_grant("sub.example.com"), target=target, now=datetime.now(UTC)
        )


def test_tier2_queries_stay_inside_the_grant() -> None:
    with pytest.raises(Tier2ScopeError):
        ensure_active_name_allowed("www.example.com")  # no active scope at all
    with active_scope(_grant("sub.example.com")):
        ensure_active_name_allowed("a.sub.example.com")
        for name in ("example.com", "www.example.com", "xsub.example.com"):
            with pytest.raises(Tier2ScopeError):
                ensure_active_name_allowed(name)


async def test_tier2_api_refuses_an_unverified_domain(tier2_env: Tier2Env) -> None:
    client = tier2_env.client()
    body = {"domain": "example.com", "allowed_tier": 2, "tier2_consent": True}
    response = await client.post("/api/investigations", json=body)
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "tier2_not_verified"
    assert tier2_env.tier2_queries() == []
    async with tier2_env.sessions() as session:
        assert await session.scalar(select(func.count()).select_from(Investigation)) == 0


async def test_tier2_api_requires_consent(tier2_env: Tier2Env) -> None:
    await tier2_env.verified()
    client = tier2_env.client()
    body = {"domain": "example.com", "allowed_tier": 2}
    response = await client.post("/api/investigations", json=body)
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "tier2_consent_required"


async def test_tier2_api_refuses_an_expired_verification(tier2_env: Tier2Env) -> None:
    await tier2_env.verified(expires_at=datetime.now(UTC) - timedelta(minutes=1))
    client = tier2_env.client()
    body = {"domain": "example.com", "allowed_tier": 2, "tier2_consent": True}
    response = await client.post("/api/investigations", json=body)
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "tier2_expired"
    status = (await client.get("/api/verifications/example.com")).json()["status"]
    assert status == "expired"


@pytest.mark.parametrize(
    ("domain", "allowed"),
    [("example.com", False), ("other.example.com", False), ("a.sub.example.com", True)],
)
async def test_tier2_api_scope_of_a_verified_subdomain(
    tier2_env: Tier2Env, domain: str, allowed: bool
) -> None:
    await tier2_env.verified("sub.example.com")
    tier2_env.plain.add("sub.example.com", "A", "192.0.2.8")
    client = tier2_env.client(tier2_env.runner([]))
    body = {"domain": domain, "allowed_tier": 2, "tier2_consent": True}
    response = await client.post("/api/investigations", json=body)
    assert response.status_code == (202 if allowed else 403), response.text


async def test_tier2_does_not_run_when_the_txt_record_was_removed(tier2_env: Tier2Env) -> None:
    await tier2_env.verified()
    tier2_env.unpublish("example.com")
    client = tier2_env.client()
    body = {"domain": "example.com", "allowed_tier": 2, "tier2_consent": True}
    created = await client.post("/api/investigations", json=body)
    assert created.status_code == 202, created.text
    detail = (await client.get(f"/api/investigations/{created.json()['id']}")).json()

    assert detail["status"] == "done"  # Tier 1 went on
    states = {c["name"]: c for c in detail["collectors"]}
    for name in ("dns_bruteforce", "axfr", "permutation"):
        assert states[name]["status"] == "skipped"
        assert states[name]["warnings"] == ["tier2_recheck_record_not_found"]
    assert states["subdomain_dns"]["status"] == "done"
    assert detail["tier2"]["outcome"] == "denied"
    assert detail["tier2"]["recheck_ok"] is False
    assert detail["tier2"]["finalized_at"] is not None
    assert tier2_env.tier2_queries() == []
    verification = (await client.get("/api/verifications/example.com")).json()
    assert verification["status"] == "revoked"
    assert verification["last_error"] == "record_not_found"


@pytest.mark.parametrize("with_audit", [False, True])
async def test_tier2_row_written_without_the_api_does_not_run_tier2(
    tier2_env: Tier2Env, with_audit: bool
) -> None:
    # As if someone wrote allowed_tier=2 straight into the database: no verification.
    runner = tier2_env.runner()
    async with tier2_env.sessions() as session:
        row = Investigation(
            domain="example.com",
            registrable_domain="example.com",
            allowed_tier=2,
            collector_status=initial_collector_status(runner.collectors),
        )
        session.add(row)
        await session.flush()
        if with_audit:
            session.add(tier2_audit.new_record(row.id, "example.com", datetime.now(UTC), {}))
        await session.commit()
    await runner.run(row.id)

    assert tier2_env.tier2_queries() == []
    async with tier2_env.sessions() as session:
        stored = await session.get(Investigation, row.id)
        assert stored is not None
        await session.refresh(stored)
        states = stored.collector_status
    expected = "tier2_not_verified" if with_audit else "tier2_no_consent"
    for name in ("dns_bruteforce", "axfr", "permutation"):
        assert states[name]["status"] == "skipped"
        assert states[name]["warnings"] == [expected]


async def test_tier2_is_not_listed_for_tier1_scans(tier2_env: Tier2Env) -> None:
    await tier2_env.verified()
    client = tier2_env.client()
    created = await client.post("/api/investigations", json={"domain": "example.com"})
    detail = (await client.get(f"/api/investigations/{created.json()['id']}")).json()
    assert {c["name"] for c in detail["collectors"]}.isdisjoint(
        {"dns_bruteforce", "axfr", "permutation"}
    )
    assert detail["tier2"] is None
    assert tier2_env.tier2_queries() == []


async def test_loopback_nameservers_are_never_used(monkeypatch: pytest.MonkeyPatch) -> None:
    # Whatever the environment says, the application only builds the real locator, and
    # that one drops nameservers at private or loopback addresses.
    for name in ("TIER2_NAMESERVERS", "TIER2_NAMESERVER", "NAMESERVERS", "DNS_NAMESERVERS"):
        monkeypatch.setenv(name, "127.0.0.1:5353")
    assert not [f for f in Settings.model_fields if "nameserver" in f or "resolver" in f]
    app = create_app(Settings())
    assert isinstance(app.state.nameservers, AuthoritativeLocator)

    zone = {
        "example.com": {"NS": ["ns1.example.com.", "ns2.example.com."]},
        "ns1.example.com": {"A": ["127.0.0.1"]},
        "ns2.example.com": {"A": ["10.0.0.53"], "AAAA": ["::1"]},
    }
    locator = AuthoritativeLocator(DnsClient(FakeResolver(zone), retries=0))
    located = await locator.locate("example.com")
    assert located.nameservers == ()
    assert located.error == "no_public_nameserver"


async def test_context_factory_uses_the_real_locator() -> None:
    async with context_factory(Settings(), cast(Any, object())) as build:
        ctx = build(validate_domain("example.com"), 2)
    assert isinstance(ctx.nameservers, AuthoritativeLocator)
    assert ctx.tier2 is None


def test_fake_nameservers_are_only_reachable_from_tests() -> None:
    # The locator that can point at 127.0.0.1 lives in tests/, which the application
    # never imports and the Docker image does not contain.
    app_dir = Path(__file__).parents[1] / "app"
    for source in app_dir.rglob("*.py"):
        text = source.read_text(encoding="utf-8")
        assert "from tests" not in text and "import tests" not in text, source
        assert "StaticLocator" not in text, source
    ignored = (Path(__file__).parents[1] / ".dockerignore").read_text().split()
    assert "tests" in ignored
