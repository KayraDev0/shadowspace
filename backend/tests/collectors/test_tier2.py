"""Tier 2 collectors and limits against the local fake DNS servers (no live network)."""

import asyncio
from collections.abc import AsyncIterator

import pytest

from app.analyzers.risk_engine import evaluate
from app.collectors.axfr_collector import AxfrCollector
from app.collectors.base import RunStatus, run_collector
from app.collectors.dns_bruteforce_collector import DnsBruteforceCollector
from app.collectors.permutation_collector import PermutationCollector, candidates
from app.core.http import HttpClient
from app.core.tier2 import (
    BudgetExhaustedError,
    StopReason,
    Tier2Budget,
    Tier2Limits,
    query_txt,
    zone_transfer,
)
from app.core.tiers import Tier2ScopeError, active_scope
from tests.fakedns import FakeDnsServer, plain_zone, running, wildcard_zone
from tests.tier2_helpers import fake_context, grant, with_session

Servers = tuple[FakeDnsServer, FakeDnsServer]


@pytest.fixture
async def servers() -> AsyncIterator[Servers]:
    zones = [plain_zone(), wildcard_zone()]
    open_ns = FakeDnsServer(zones, allow_axfr=True, name="ns1.example.com")
    closed_ns = FakeDnsServer(zones, allow_axfr=False, name="ns2.example.com")
    async with running(open_ns, closed_ns):
        yield open_ns, closed_ns


def _names(run_assets: list[object]) -> set[str]:
    return {a.value for a in run_assets if getattr(a, "type", None) == "subdomain"}  # type: ignore[attr-defined]


async def test_bruteforce_finds_names_without_wildcard(
    servers: Servers, http_client: HttpClient
) -> None:
    ctx = with_session(fake_context(http_client, servers[0], list(servers)))
    run = await run_collector(DnsBruteforceCollector(), ctx)
    assert run.status is RunStatus.DONE, run.result.errors
    found = _names(run.result.assets)
    assert {"www.example.com", "mail.example.com", "dev.example.com", "vpn.example.com"} <= found
    assert "blog.example.com" in found  # a CNAME inside the zone
    assert "ss-internal-7.example.com" not in found  # not in the wordlist
    assert run.result.raw["wildcard"] == {"enabled": False, "filtered": 0}
    assert run.result.raw["wordlist"]["source"] == "bundled"
    assert ctx.tier2 is not None
    assert ctx.tier2.budget.counts["bruteforce"] == run.result.raw["queries"]
    for asset in run.result.assets:
        if asset.type == "subdomain":
            assert asset.attributes["sources"] == ["dns_bruteforce"]


async def test_bruteforce_ignores_wildcard_answers(
    servers: Servers, http_client: HttpClient
) -> None:
    ctx = with_session(fake_context(http_client, servers[0], list(servers), "wild.example.com"))
    run = await run_collector(DnsBruteforceCollector(), ctx)
    assert run.status is RunStatus.DONE, run.result.errors
    found = _names(run.result.assets)
    # `app` has its own address; `www` and every other label get the wildcard's address.
    assert found == {"app.wild.example.com"}
    assert run.result.raw["wildcard"]["enabled"] is True
    assert run.result.raw["wildcard"]["filtered"] > 1000


async def test_bruteforce_without_session_does_nothing(
    servers: Servers, http_client: HttpClient
) -> None:
    ctx = fake_context(http_client, servers[0], list(servers))
    run = await DnsBruteforceCollector().collect(ctx)
    assert run.skipped
    assert servers[0].queries == []


async def test_permutations_are_capped_and_spread_over_seeds() -> None:
    seeds = ["dev.example.com", "api.example.com"]
    names = candidates(seeds, ["staging", "test", "prod"], set(), limit=7)
    assert len(names) == 7
    # Round-robin: both seeds get candidates before the third word is used.
    assert {"staging-dev.example.com", "staging-api.example.com"} <= set(names)
    assert not any(name.startswith("prod") for name in names)


async def test_permutation_finds_sibling_names(servers: Servers, http_client: HttpClient) -> None:
    ctx = with_session(fake_context(http_client, servers[0], list(servers)), Tier2Limits(qps=500.0))
    ctx.discoveries.add("dev.example.com", "dns_bruteforce")
    # Only reported by the web archive: not a seed.
    ctx.discoveries.add("old.example.com", "wayback")
    run = await run_collector(PermutationCollector(), ctx)
    assert run.status is RunStatus.DONE, run.result.errors
    assert run.result.raw["seeds"] == 1
    assert "dev-api.example.com" in _names(run.result.assets)


async def test_permutation_limit_bounds_the_queries(
    servers: Servers, http_client: HttpClient
) -> None:
    limits = Tier2Limits(qps=500.0, max_permutations=25)
    ctx = with_session(fake_context(http_client, servers[0], list(servers)), limits)
    ctx.discoveries.add("dev.example.com", "dns_bruteforce")
    run = await run_collector(PermutationCollector(), ctx)
    assert run.result.raw["candidates"] == 25
    assert run.result.raw["limit_reached"] is True
    # 25 candidates plus the wildcard probes of their parent zones.
    assert run.result.raw["queries"] <= 25 + 3 * run.result.raw["probed_zones"]


async def test_axfr_from_an_open_nameserver(servers: Servers, http_client: HttpClient) -> None:
    ctx = with_session(fake_context(http_client, servers[0], list(servers)))
    run = await run_collector(AxfrCollector(), ctx)
    assert run.status is RunStatus.DONE, run.result.errors
    raw = run.result.raw
    assert raw["open"] is True
    assert raw["open_servers"] == [servers[0].nameserver.label]
    states = {s["nameserver"]: s["status"] for s in raw["servers"]}
    assert states == {
        servers[0].nameserver.label: "allowed",
        servers[1].nameserver.label: "refused",
    }
    names = _names(run.result.assets)
    assert "ss-internal-7.example.com" in names
    assert all(
        a.attributes["sources"] == ["axfr"] for a in run.result.assets if a.type == "subdomain"
    )
    # Exactly one attempt per nameserver.
    assert [q for q in servers[0].queries if q[2] == "AXFR"] == [("tcp", "example.com", "AXFR")]
    assert {m.rule.id for m in evaluate({"axfr": raw})} == {"DNS-003"}


async def test_axfr_refused_everywhere(http_client: HttpClient) -> None:
    zones = [plain_zone()]
    first = FakeDnsServer(zones, name="ns1.example.com")
    second = FakeDnsServer(zones, name="ns2.example.com")
    async with running(first, second):
        ctx = with_session(fake_context(http_client, first, [first, second]))
        run = await run_collector(AxfrCollector(), ctx)
    assert run.result.raw["open"] is False
    assert _names(run.result.assets) == set()
    assert {m.rule.id for m in evaluate({"axfr": run.result.raw})} == set()


async def test_axfr_zone_above_the_verified_name_is_not_transferred(
    servers: Servers, http_client: HttpClient
) -> None:
    # sub.example.com is verified, but its records live in the example.com zone.
    ctx = with_session(
        fake_context(http_client, servers[0], list(servers), "sub.example.com"),
        tier2_grant=grant("sub.example.com"),
    )
    run = await run_collector(AxfrCollector(), ctx)
    assert run.result.raw.get("outside_scope") is True
    assert not any(q[2] == "AXFR" for q in servers[0].queries)


async def test_zone_transfer_refuses_names_outside_the_grant(servers: Servers) -> None:
    with active_scope(grant("wild.example.com")), pytest.raises(Tier2ScopeError):
        await zone_transfer(servers[0].nameserver, "example.com", max_records=10)


async def test_txt_falls_back_to_tcp_when_truncated(servers: Servers) -> None:
    zone = servers[0].zones[0]
    zone.add("_shadowspace-challenge.example.com", "TXT", "shadowspace-verify=abc")
    servers[0].truncate.add("_shadowspace-challenge.example.com")
    answer = await query_txt(servers[0].nameserver, "_shadowspace-challenge.example.com")
    assert answer.used_tcp is True
    assert answer.values == ("shadowspace-verify=abc",)
    transports = [q[0] for q in servers[0].queries if q[1].startswith("_shadowspace")]
    assert transports == ["udp", "tcp"]


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0
        self.slept = 0.0

    def __call__(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.now += seconds
        self.slept += seconds


async def test_rate_limiter_spaces_queries() -> None:
    clock = FakeClock()
    budget = Tier2Budget(Tier2Limits(qps=10.0), asyncio.Event(), clock, clock.sleep)
    for _ in range(30):
        await budget.acquire("bruteforce")
    # A full bucket allows 10 at once; the other 20 come at 10 per second.
    assert clock.slept == pytest.approx(2.0)
    assert budget.counts["bruteforce"] == 30


async def test_query_ceiling() -> None:
    budget = Tier2Budget(Tier2Limits(qps=100.0, max_queries=3), asyncio.Event())
    for _ in range(3):
        await budget.acquire("axfr")
    with pytest.raises(BudgetExhaustedError) as caught:
        await budget.acquire("axfr")
    assert caught.value.reason is StopReason.QUERIES
    assert budget.total == 3


async def test_time_budget() -> None:
    clock = FakeClock()
    budget = Tier2Budget(
        Tier2Limits(qps=100.0, time_budget_s=5), asyncio.Event(), clock, clock.sleep
    )
    await budget.acquire("bruteforce")
    clock.now = 5.0
    with pytest.raises(BudgetExhaustedError) as caught:
        await budget.acquire("bruteforce")
    assert caught.value.reason is StopReason.TIME


async def test_stop_ends_bruteforce_and_keeps_what_was_found(
    servers: Servers, http_client: HttpClient
) -> None:
    stop = asyncio.Event()
    ctx = with_session(
        fake_context(http_client, servers[0], list(servers)), Tier2Limits(qps=200.0), stop=stop
    )

    async def press_stop() -> None:
        while len(servers[0].queries) < 300:  # noqa: ASYNC110 - polls a plain list
            await asyncio.sleep(0.01)
        stop.set()

    presser = asyncio.create_task(press_stop())
    run = await run_collector(DnsBruteforceCollector(), ctx)
    await presser
    assert run.status is RunStatus.DONE
    assert run.result.raw["stopped_reason"] == "stopped"
    assert run.result.raw["queried"] < 2000
    assert "stopped_by_user" in run.result.warnings
    # The top of the list was asked first and is kept.
    assert "www.example.com" in _names(run.result.assets)
