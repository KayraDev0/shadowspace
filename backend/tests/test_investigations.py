"""End to end: API -> runner -> collectors (offline fixtures) -> database -> API."""

import asyncio
import time
import uuid
from collections.abc import AsyncIterator, Callable
from typing import Any

import httpx
import pytest
import respx
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.collectors.base import (
    AssetIn,
    BaseCollector,
    CollectorResult,
    InvestigationContext,
)
from app.core.config import Settings
from app.core.validation import DomainTarget
from app.main import create_app
from app.models import Investigation, RawEvidence
from app.models.enums import AssetType
from app.services.investigation_runner import InvestigationRunner, sanitize
from app.services.queue import QueueUnavailableError
from app.services.registry import build_collectors, for_tier
from tests.conftest import BOOTSTRAP, ContextFactory
from tests.fakes import FakeWhois, Zone, fixture_text
from tests.sources import SOURCE_URLS

Sessions = async_sessionmaker[AsyncSession]
ClientFactory = Callable[..., httpx.AsyncClient]


class InlineQueue:
    """Runs the job during the request; the real queue is covered by test_worker.py."""

    def __init__(self, runner: InvestigationRunner) -> None:
        self.runner = runner

    async def enqueue(self, investigation_id: uuid.UUID) -> None:
        await self.runner.run(investigation_id)


@pytest.fixture
async def api(db_sessions: Sessions, make_context: ContextFactory) -> AsyncIterator[ClientFactory]:
    clients: list[httpx.AsyncClient] = []

    def factory(
        zone: Zone | None = None,
        whois: FakeWhois | None = None,
        collectors: list[BaseCollector] | None = None,
        concurrency: int = 8,
        context: dict[str, Any] | None = None,
    ) -> httpx.AsyncClient:
        def build(target: DomainTarget, allowed_tier: int) -> InvestigationContext:
            extra = context or {}
            return make_context(
                target.fqdn, zone=zone, whois=whois, allowed_tier=allowed_tier, **extra
            )

        selected = collectors or build_collectors()
        app = create_app(Settings())
        app.state.sessions = db_sessions
        app.state.collectors = selected
        app.state.queue = InlineQueue(
            InvestigationRunner(db_sessions, selected, build, concurrency)
        )
        client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://localhost"
        )
        clients.append(client)
        return client

    yield factory
    for client in clients:
        await client.aclose()


async def investigate(client: httpx.AsyncClient, domain: str) -> dict[str, Any]:
    created = await client.post("/api/investigations", json={"domain": domain})
    assert created.status_code == 202, created.text
    assert created.json()["status"] == "pending"
    # InlineQueue finishes the investigation before the response is returned.
    detail = await client.get(f"/api/investigations/{created.json()['id']}")
    assert detail.status_code == 200, detail.text
    return dict(detail.json())


async def test_healthy_domain(api: ClientFactory, rdap_routes: respx.MockRouter) -> None:
    client = api()
    started = time.perf_counter()
    detail = await investigate(client, "Example.COM.")
    elapsed = time.perf_counter() - started

    assert elapsed < 5
    assert (detail["domain"], detail["status"], detail["progress"]) == ("example.com", "done", 100)
    assert detail["changed_limits"] == []
    states = [(c["name"], c["status"], c["errors"]) for c in detail["collectors"]]
    assert states[:3] == [("rdap", "done", []), ("dns", "done", []), ("email", "done", [])]
    assert states[3:] == [
        *((name, "done", []) for name in SOURCE_URLS),
        ("subfinder", "skipped", []),
        ("subdomain_dns", "done", []),
        ("targets", "done", []),
        ("wildcard_probe", "done", []),
        # The test context may not contact any host.
        ("tls", "skipped", []),
        ("http", "skipped", []),
        # Needs no contact: it only reads what other steps collected.
        ("tech", "done", []),
        ("internetdb", "done", []),
        ("asn", "done", []),
        ("takeover", "done", []),
    ]
    stats = {c["name"]: c["stats"] for c in detail["collectors"]}
    assert stats["crtsh"] == {"found": 4}
    assert {g["category"]: (g["grade"], g["incomplete"]) for g in detail["grades"]} == {
        "domain": ("A", False),
        "dns": ("A", False),
        "email": ("A", False),
        # None of the fixture subdomains resolve, so there is nothing to report.
        "subdomain": ("A", False),
        # No host may be contacted from the tests, and no passive data exists for them.
        "tls": (None, True),
        "web": (None, True),
        "exposure": (None, True),
        # No name has a CNAME, so there is nothing to grade.
        "takeover": (None, False),
    }
    assert sum(detail["finding_counts"].values()) == 0
    assert detail["asset_counts"]["ns"] == 2
    assert detail["asset_counts"]["mx"] == 2  # merged from the dns and email collectors
    assert detail["facts"]["domain"]["registrar"] == "Example Registrar, Inc."
    assert "response" not in detail["facts"]["domain"]

    base = f"/api/investigations/{detail['id']}"
    subdomains = (await client.get(f"{base}/assets", params={"type": "subdomain"})).json()
    merged = {a["value"]: a["attributes"]["sources"] for a in subdomains["items"]}
    assert len(merged) == subdomains["total"] == detail["asset_counts"]["subdomain"]
    assert merged["www.example.com"] == ["certspotter", "crtsh", "hackertarget", "otx", "wayback"]
    assert not any(name.endswith((".org", ".net")) for name in merged)
    # Verification ran after every source and covered each name.
    assert all(a["attributes"]["status"] for a in subdomains["items"])
    verifier = stats["subdomain_dns"]
    assert verifier["found"] == verifier["total"] == verifier["checked"] == len(merged)
    assert detail["facts"]["subdomain"]["counts"]["total"] == len(merged)
    assets = (await client.get(f"{base}/assets", params={"type": "mx"})).json()
    assert assets["total"] == 2
    assert assets["items"][0]["attributes"] == {"priority": 10}
    relations = (await client.get(f"{base}/relations", params={"limit": 3})).json()
    assert len(relations["items"]) == 3
    assert relations["total"] > 3


async def test_encoding_leftovers_are_not_saved(
    api: ClientFactory, rdap_routes: respx.MockRouter
) -> None:
    rdap_routes.get(url__startswith=SOURCE_URLS["wayback"]).respond(
        200, text=fixture_text("wayback/residue.example.com.txt")
    )
    client = api()
    detail = await investigate(client, "example.com")

    base = f"/api/investigations/{detail['id']}"
    page = (await client.get(f"{base}/assets", params={"type": "subdomain", "limit": 500})).json()
    saved = {a["value"] for a in page["items"]}
    assert not {f"{n}.example.com" for n in ("2ftestphp", "5cwww", "25252fwww")} & saved
    assert "testphp.example.com" in saved
    discarded = detail["facts"]["subdomain"]["discarded"]
    assert discarded["count"] == 5
    assert {
        "name": "5cwww.example.com",
        "reason": "encoding_leftover",
        "related": "www.example.com",
    } in discarded["names"]
    assert detail["facts"]["subdomain"]["counts"]["total"] == len(saved)
    relations = (await client.get(f"{base}/relations", params={"limit": 500})).json()
    ids = {a["id"] for a in page["items"]}
    has_subdomain = [r for r in relations["items"] if r["type"] == "has_subdomain"]
    assert len(has_subdomain) == len(ids)
    attributes = {a["value"]: a["attributes"] for a in page["items"]}
    ghost = attributes["2fghost.example.com"]
    assert (ghost["confidence"], ghost["suspicious"]) == ("low", True)
    assert ghost["suspicion"] == {"reason": "encoding_leftover", "related": None}
    assert attributes["www.example.com"]["confidence"] == "high"
    assert "suspicious" not in attributes["www.example.com"]


async def test_weak_domain_findings(
    api: ClientFactory, rdap_routes: respx.MockRouter, db_sessions: Sessions
) -> None:
    zone: Zone = {
        "example.com": {
            "A": ["192.0.2.10"],
            "MX": ["10 mx1.example.com."],
            "TXT": ["v=spf1 +all", "bad\\000byte"],
        },
        "_dmarc.example.com": {"TXT": ["v=DMARC1; p=none"]},
    }
    client = api(zone=zone)
    detail = await investigate(client, "example.com")
    base = f"/api/investigations/{detail['id']}/findings"

    page = (await client.get(base)).json()
    assert [f["rule_id"] for f in page["items"]] == [
        "EMAIL-002",
        "EMAIL-003",
        "DNS-001",
        "DNS-002",
        "EMAIL-009",
        "EMAIL-010",
    ]
    first = page["items"][0]
    assert first["severity"] == "high"
    assert first["evidence"]["email.spf.record"] == "v=spf1 +all"
    assert first["references"] and first["asset_id"]
    assert first["title_tr"] and first["explanation_en"] and first["remediation_tr"]

    assert detail["finding_counts"] == {
        "info": 0,
        "low": 4,
        "medium": 1,
        "high": 1,
        "critical": 0,
    }
    grades = {g["category"]: g["grade"] for g in detail["grades"]}
    surface = {"tls": None, "web": None, "exposure": None, "takeover": None}
    assert grades == {"domain": "A", "dns": "B", "email": "D", "subdomain": "A", **surface}

    filtered = (await client.get(base, params={"severity": "low", "category": "email"})).json()
    assert filtered["total"] == 2
    paged = (await client.get(base, params={"limit": 2, "offset": 2})).json()
    assert [f["rule_id"] for f in paged["items"]] == ["DNS-001", "DNS-002"]

    listing = (await client.get("/api/investigations")).json()
    mine = next(i for i in listing["items"] if i["id"] == detail["id"])
    assert mine["finding_counts"] == detail["finding_counts"]
    assert listing["severity_totals"]["high"] >= 1

    async with db_sessions() as session:
        durations = (
            await session.execute(select(RawEvidence.collector, RawEvidence.duration_ms))
        ).all()
    assert {name for name, _ in durations} == {c.name for c in for_tier(build_collectors(), 1)}


async def test_expiring_com_tr_domain_without_mail(
    api: ClientFactory, rdap_routes: respx.MockRouter
) -> None:
    whois = FakeWhois(
        {
            ("whois.iana.org", "tr"): fixture_text("whois/iana_tr.txt"),
            ("whois.trabis.test", "example.com.tr"): fixture_text("whois/example.com.tr.txt"),
        }
    )
    zone: Zone = {"example.com.tr": {"A": ["192.0.2.10"]}}
    client = api(zone=zone, whois=whois)
    detail = await investigate(client, "example.com.tr")
    page = (await client.get(f"/api/investigations/{detail['id']}/findings")).json()
    ids = {f["rule_id"] for f in page["items"]}
    assert {"DOMAIN-001", "EMAIL-001", "EMAIL-008", "EMAIL-011"} <= ids


async def test_total_failure_leaves_nothing_graded(
    api: ClientFactory, rdap_routes: respx.MockRouter
) -> None:
    rdap_routes.get(BOOTSTRAP).mock(side_effect=httpx.ConnectError("down"))
    detail = await investigate(api(zone={"*": {}}), "example.com")

    assert detail["status"] == "done"
    assert all(c["errors"] for c in detail["collectors"][:3])
    assert sum(detail["finding_counts"].values()) == 0
    # The sources still answered, but without working DNS nothing could be verified.
    grades = {g["category"]: (g["grade"], g["incomplete"]) for g in detail["grades"]}
    assert [grades[name][0] for name in ("domain", "dns", "email")] == [None, None, None]
    assert grades["subdomain"][1] is True


async def test_slow_source_delays_only_the_verification(
    api: ClientFactory, rdap_routes: respx.MockRouter
) -> None:
    order: list[str] = []

    class SlowSource(BaseCollector):
        name = "slow_source"
        namespace = "slow_source"
        tier = 0
        provides_discoveries = True

        async def collect(self, ctx: InvestigationContext) -> CollectorResult:
            await asyncio.sleep(0.2)
            order.append("source")
            asset = AssetIn(type=AssetType.SUBDOMAIN, value="late.example.com")
            return CollectorResult(assets=[asset])

    class Independent(BaseCollector):
        name = "independent"
        namespace = "independent"
        tier = 1

        async def collect(self, ctx: InvestigationContext) -> CollectorResult:
            order.append("independent")
            return CollectorResult()

    class Consumer(BaseCollector):
        name = "consumer"
        namespace = "consumer"
        tier = 1
        consumes_discoveries = True

        async def collect(self, ctx: InvestigationContext) -> CollectorResult:
            order.append("consumer")
            assert ctx.discoveries.snapshot() == {"late.example.com": ["slow_source"]}
            return CollectorResult()

    # The consumer comes first and only one collector may run at a time.
    client = api(collectors=[Consumer(), Independent(), SlowSource()], concurrency=1)
    detail = await investigate(client, "example.com")
    assert order == ["independent", "source", "consumer"]
    assert {c["status"] for c in detail["collectors"]} == {"done"}


async def test_subdomain_findings_keep_every_name(
    api: ClientFactory, rdap_routes: respx.MockRouter
) -> None:
    names = [f"dev{index}.example.com" for index in range(130)]
    rdap_routes.get(url__startswith=SOURCE_URLS["hackertarget"]).respond(
        200, text="".join(f"{name},10.0.0.1\n" for name in names)
    )
    zone: Zone = {name: {"A": ["10.0.0.1"]} for name in names}
    client = api(zone=zone)
    detail = await investigate(client, "example.com")

    assert len(detail["facts"]["subdomain"]["dev"]["names"]) == 100
    params = {"category": "subdomain"}
    page = (await client.get(f"/api/investigations/{detail['id']}/findings", params=params)).json()
    findings = {f["rule_id"]: f for f in page["items"]}
    assert set(findings) == {"SUBDOMAIN-002", "SUBDOMAIN-003"}
    assert len(findings["SUBDOMAIN-003"]["evidence"]["subdomain.dev.names"]) == 130
    grade = next(g for g in detail["grades"] if g["category"] == "subdomain")
    assert grade["grade"] == "B"


class Exploding(BaseCollector):
    name = "exploding"
    namespace = "exploding"
    tier = 1

    async def collect(self, ctx: InvestigationContext) -> CollectorResult:
        raise RuntimeError("secret internals")


async def test_failing_collector_does_not_stop_the_others(
    api: ClientFactory, rdap_routes: respx.MockRouter
) -> None:
    client = api(collectors=[*build_collectors(), Exploding()])
    detail = await investigate(client, "example.com")
    states = {c["name"]: c for c in detail["collectors"]}
    assert detail["status"] == "done"
    assert states["exploding"]["status"] == "error"
    assert states["exploding"]["errors"] == ["unexpected_error|type=RuntimeError"]
    assert states["dns"]["status"] == "done"


async def test_dependent_of_a_failed_collector_is_stored_as_skipped(
    api: ClientFactory, rdap_routes: respx.MockRouter
) -> None:
    class Dependent(BaseCollector):
        name = "dependent"
        namespace = "dependent"
        tier = 1
        depends_on = ("exploding",)

        async def collect(self, ctx: InvestigationContext) -> CollectorResult:
            raise AssertionError("must not run")

    client = api(collectors=[Dependent(), Exploding(), *build_collectors()])
    detail = await investigate(client, "example.com")
    states = {c["name"]: c for c in detail["collectors"]}
    assert (detail["status"], detail["progress"]) == ("done", 100)
    assert states["dependent"]["status"] == "skipped"
    assert states["dependent"]["warnings"] == ["dependency_failed|collector=exploding"]


async def test_all_collectors_failing_marks_the_investigation_failed(api: ClientFactory) -> None:
    detail = await investigate(api(collectors=[Exploding()]), "example.com")
    assert (detail["status"], detail["grades"]) == ("failed", [])


@pytest.mark.parametrize(
    ("domain", "code"),
    [("127.0.0.1", "ip_address"), ("localhost", "reserved_name"), ("a.internal", "reserved_name")],
)
async def test_invalid_target_is_rejected_and_not_stored(
    api: ClientFactory, db_sessions: Sessions, domain: str, code: str
) -> None:
    async with db_sessions() as session:
        before = await session.scalar(select(func.count()).select_from(Investigation))
    response = await api().post("/api/investigations", json={"domain": domain})
    assert response.status_code == 422
    assert response.json()["detail"]["code"] == code
    async with db_sessions() as session:
        assert await session.scalar(select(func.count()).select_from(Investigation)) == before


@pytest.mark.parametrize("tier", [0, 3, "2; drop"])
async def test_only_tiers_one_and_two_can_be_requested(api: ClientFactory, tier: object) -> None:
    body = {"domain": "example.com", "allowed_tier": tier}
    assert (await api().post("/api/investigations", json=body)).status_code == 422


async def test_cross_site_simple_request_is_rejected(api: ClientFactory) -> None:
    # A foreign page can send text/plain without a CORS preflight.
    response = await api().post(
        "/api/investigations",
        content='{"domain": "example.com"}',
        headers={"Content-Type": "text/plain"},
    )
    assert response.status_code == 422


async def test_unknown_host_header_is_rejected(api: ClientFactory) -> None:
    response = await api().get("/api/health", headers={"Host": "rebind.example.com"})
    assert response.status_code == 400


async def test_health_and_not_found(api: ClientFactory) -> None:
    client = api()
    assert (await client.get("/api/health")).json()["database"] == "ok"
    missing = "/api/investigations/00000000-0000-0000-0000-000000000000"
    for path in (missing, f"{missing}/assets", f"{missing}/findings", f"{missing}/relations"):
        assert (await client.get(path)).status_code == 404


async def test_unavailable_queue_fails_the_investigation(
    api: ClientFactory, db_sessions: Sessions
) -> None:
    class DownQueue:
        async def enqueue(self, investigation_id: uuid.UUID) -> None:
            raise QueueUnavailableError("down")

    client = api()
    client._transport.app.state.queue = DownQueue()  # type: ignore[attr-defined]
    response = await client.post("/api/investigations", json={"domain": "example.com"})
    assert response.status_code == 503
    assert response.json()["detail"]["code"] == "queue_unavailable"
    listed = (await client.get("/api/investigations", params={"limit": 1})).json()
    assert listed["items"][0]["status"] == "failed"


def test_sanitize_removes_what_postgres_rejects() -> None:
    assert sanitize({"a\x00": ["b\x00", "\udcff", 1, None]}) == {"a": ["b", "?", 1, None]}
