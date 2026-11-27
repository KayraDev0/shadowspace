import asyncio
import json
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

import httpx
import pytest
import respx
from pydantic import SecretStr

from app.collectors.base import CollectorRun, InvestigationContext, RunStatus, run_collector
from app.collectors.certspotter_collector import CertSpotterCollector
from app.collectors.crtsh_collector import CrtshCollector
from app.collectors.hackertarget_collector import HackerTargetCollector
from app.collectors.otx_collector import OtxCollector
from app.collectors.subdomains import SubdomainSource
from app.collectors.wayback_collector import WaybackCollector
from app.models.enums import AssetType, RelationType
from tests.conftest import ContextFactory
from tests.fakes import MemoryCache, fixture_text
from tests.sources import SOURCE_URLS, mock_sources


async def no_sleep(seconds: float) -> None:
    return None


@dataclass(frozen=True)
class Case:
    collector: type[SubdomainSource]
    found: list[str]
    empty: str
    malformed: str

    @property
    def name(self) -> str:
        return self.collector.name

    def build(self) -> SubdomainSource:
        source = self.collector()
        source._sleep = no_sleep
        return source


def names(*labels: str) -> list[str]:
    return [f"{label}.example.com" for label in labels]


CASES = [
    Case(CrtshCollector, names("api", "dev", "old", "www"), "[]", "<html>502</html>"),
    Case(CertSpotterCollector, names("mail", "staging", "www"), "[]", '{"code": "x"}'),
    Case(WaybackCollector, names("blog", "legacy", "www"), "", "<html> <body> </body>"),
    Case(OtxCollector, names("vpn", "www"), '{"passive_dns": []}', '{"detail": "nope"}'),
    Case(HackerTargetCollector, names("ftp", "www"), "No DNS A records found", "<html></html>"),
]


@pytest.fixture
def router() -> Iterator[respx.MockRouter]:
    with respx.mock(assert_all_called=False) as router:
        yield router


def found(run: CollectorRun) -> list[str]:
    return [a.value for a in run.result.assets if a.type is AssetType.SUBDOMAIN]


async def run(case: Case, ctx: InvestigationContext) -> CollectorRun:
    return await run_collector(case.build(), ctx)


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.name)
async def test_success(case: Case, make_context: ContextFactory, router: respx.MockRouter) -> None:
    mock_sources(router)
    cache = MemoryCache()
    result = await run(case, make_context(cache=cache))

    assert (result.status, result.result.errors, result.result.warnings) == (
        RunStatus.DONE,
        [],
        [],
    )
    assert found(result) == case.found
    assert result.result.raw == {"found": len(case.found), "cached": False, "answered": True}
    subdomain = next(a for a in result.result.assets if a.type is AssetType.SUBDOMAIN)
    expected: dict[str, object] = {"sources": [case.name]}
    if case.name == "wayback":
        expected["archived_urls"] = subdomain.attributes["archived_urls"]
        assert subdomain.attributes["archived_urls"] >= 1
    assert subdomain.attributes == expected
    edges = {
        (r.source.value, r.target.value)
        for r in result.result.relations
        if r.type is RelationType.HAS_SUBDOMAIN
    }
    assert edges == {("example.com", name) for name in case.found}
    ((key, entries),) = cache.data.items()
    assert key == (case.build().cache_key, "example.com")
    # Entries may carry the number of archived URLs after the name.
    assert [entry.split()[0] for entry in entries] == case.found


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.name)
async def test_cached_result_needs_no_request(
    case: Case, make_context: ContextFactory, router: respx.MockRouter
) -> None:
    cache = MemoryCache()
    # Out-of-scope data in the cache is filtered again.
    cache.data[(case.build().cache_key, "example.com")] = ["a.example.com", "a.example.org"]
    result = await run(case, make_context(cache=cache))
    assert found(result) == ["a.example.com"]
    assert result.result.raw["cached"] is True
    assert not router.calls


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.name)
async def test_empty(case: Case, make_context: ContextFactory, router: respx.MockRouter) -> None:
    router.get(url__startswith=SOURCE_URLS[case.name]).respond(200, text=case.empty)
    result = await run(case, make_context())
    assert (found(result), result.result.errors, result.result.warnings) == ([], [], [])


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.name)
@pytest.mark.parametrize(
    ("reply", "error"),
    [
        (httpx.ReadTimeout("slow"), "request_timeout"),
        (httpx.ConnectError("down"), "request_failed|reason=ConnectError"),
        (httpx.Response(403), "http_status|status=403"),
        (httpx.Response(503), "http_status|status=503"),
    ],
    ids=["timeout", "unreachable", "forbidden", "unavailable"],
)
async def test_failures_are_reported_and_not_cached(
    case: Case,
    reply: Any,
    error: str,
    make_context: ContextFactory,
    router: respx.MockRouter,
) -> None:
    route = router.get(url__startswith=SOURCE_URLS[case.name]).mock(side_effect=[reply] * 3)
    cache = MemoryCache()
    result = await run(case, make_context(cache=cache))
    assert (result.status, result.result.errors) == (RunStatus.DONE, [error])
    assert (found(result), cache.data) == ([], {})
    attempts = 1 if error.endswith("403") else len(case.collector.backoff_s) + 1
    assert route.call_count == attempts


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.name)
async def test_rate_limit_is_a_warning(
    case: Case, make_context: ContextFactory, router: respx.MockRouter
) -> None:
    router.get(url__startswith=SOURCE_URLS[case.name]).respond(429)
    cache = MemoryCache()
    result = await run(case, make_context(cache=cache))
    assert (result.status, result.result.errors) == (RunStatus.DONE, [])
    assert result.result.warnings == ["rate_limited"]
    assert cache.data == {}


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.name)
async def test_malformed_reply(
    case: Case, make_context: ContextFactory, router: respx.MockRouter
) -> None:
    router.get(url__startswith=SOURCE_URLS[case.name]).respond(200, text=case.malformed)
    result = await run(case, make_context())
    assert (result.status, result.result.errors) == (RunStatus.DONE, ["invalid_response"])


async def test_retry_with_backoff_recovers(
    make_context: ContextFactory, router: respx.MockRouter
) -> None:
    delays: list[float] = []

    async def record(seconds: float) -> None:
        delays.append(seconds)

    router.get(url__startswith=SOURCE_URLS["crtsh"]).mock(
        side_effect=[
            httpx.Response(502),
            httpx.ReadTimeout("slow"),
            httpx.Response(200, text=fixture_text("crtsh/example.com.json")),
        ]
    )
    result = await run_collector(CrtshCollector(sleep=record), make_context())
    assert (result.result.errors, delays) == ([], [2.0, 5.0])
    assert found(result)


async def test_hackertarget_quota_message_is_a_warning(
    make_context: ContextFactory, router: respx.MockRouter
) -> None:
    router.get(url__startswith=SOURCE_URLS["hackertarget"]).respond(
        200, text="API count exceeded - Increase Quota with Membership"
    )
    result = await run_collector(HackerTargetCollector(), make_context())
    assert (result.result.errors, result.result.warnings) == ([], ["rate_limited"])


async def test_wayback_keeps_host_names_only(
    make_context: ContextFactory, router: respx.MockRouter
) -> None:
    mock_sources(router)
    result = await run_collector(WaybackCollector(), make_context())
    dumped = result.result.model_dump_json()
    for secret in ("SECRETTOKEN", "private/path", "user@", "robots"):
        assert secret not in dumped


async def test_certspotter_pages_with_key_and_keeps_partial_data(
    make_context: ContextFactory, router: respx.MockRouter
) -> None:
    route = router.get(url__startswith=SOURCE_URLS["certspotter"]).mock(
        side_effect=[
            httpx.Response(200, text=fixture_text("certspotter/page1.json")),
            httpx.Response(429),
            httpx.Response(429),
        ]
    )
    source = CertSpotterCollector(SecretStr("test-key"))
    source._sleep = no_sleep
    cache = MemoryCache()
    result = await run_collector(source, make_context(cache=cache))

    assert found(result) == names("mail", "staging", "www")
    assert (result.result.warnings, cache.data) == (["rate_limited"], {})
    first, second = (call.request for call in route.calls[:2])
    assert first.headers["Authorization"] == "Bearer test-key"
    assert first.headers["User-Agent"].startswith("ShadowSpace/")
    assert second.url.params["after"] == "102"
    assert "test-key" not in result.result.model_dump_json()


@pytest.mark.parametrize("api_key", [None, SecretStr("")])
async def test_otx_works_without_a_key(
    make_context: ContextFactory, router: respx.MockRouter, api_key: SecretStr | None
) -> None:
    mock_sources(router)
    result = await run_collector(OtxCollector(api_key), make_context())
    assert found(result) == names("vpn", "www")
    assert "X-OTX-API-KEY" not in router.calls.last.request.headers


async def test_otx_sends_the_key_only_to_otx(
    make_context: ContextFactory, router: respx.MockRouter
) -> None:
    otx = router.get(url__startswith=SOURCE_URLS["otx"]).respond(
        302, headers={"Location": "https://elsewhere.example.net/"}
    )
    elsewhere = router.get(url__startswith="https://elsewhere.example.net/").respond(200)
    cache = MemoryCache()

    result = await run_collector(OtxCollector(SecretStr("test-key")), make_context(cache=cache))

    assert otx.calls.last.request.headers["X-OTX-API-KEY"] == "test-key"
    assert elsewhere.call_count == 0
    assert (result.result.errors, cache.data) == (["http_status|status=302"], {})
    assert "test-key" not in result.result.model_dump_json()


async def test_crtsh_parses_a_recorded_response(
    make_context: ContextFactory, router: respx.MockRouter
) -> None:
    """A real crt.sh answer (anonymised): repeated entries and a name from another domain."""
    recorded = fixture_text("crtsh/recorded.json")
    assert len(json.loads(recorded)) == 24 and '"common_name":"example.org"' in recorded
    router.get(url__startswith=SOURCE_URLS["crtsh"]).respond(200, text=recorded)

    result = await run_collector(CrtshCollector(), make_context())

    assert found(result) == names("demo")
    assert (result.result.errors, result.result.warnings) == ([], [])


async def test_one_source_has_headroom_above_the_limit(
    make_context: ContextFactory, router: respx.MockRouter
) -> None:
    # The real limit is applied after all sources, where multi-source names are known.
    mock_sources(router)
    result = await run_collector(CrtshCollector(), make_context(subdomain_max=2))
    assert len(found(result)) > 2
    assert result.result.warnings == []


async def test_a_huge_source_is_cut_by_rank_not_alphabetically(
    make_context: ContextFactory, router: respx.MockRouter
) -> None:
    listed = [f"node-{i}.example.com" for i in range(40)] + ["www.example.com", "zeta.example.com"]
    entries = [{"name_value": name, "common_name": name} for name in listed]
    router.get(url__startswith=SOURCE_URLS["crtsh"]).respond(200, json=entries)

    result = await run_collector(CrtshCollector(), make_context(subdomain_max=1))

    kept = found(result)
    assert len(kept) == 10
    assert {"www.example.com", "zeta.example.com"} <= set(kept)
    assert result.result.warnings == ["subdomain_limit|limit=10|dropped=32"]


async def test_investigated_subdomain_is_not_listed_again(
    make_context: ContextFactory, router: respx.MockRouter
) -> None:
    mock_sources(router)
    result = await run_collector(CrtshCollector(), make_context("www.example.com"))
    assert found(result) == names("api", "dev", "old")


async def test_concurrent_runs_are_independent(
    make_context: ContextFactory, router: respx.MockRouter
) -> None:
    mock_sources(router)
    runs = await asyncio.gather(*(run(case, make_context()) for case in CASES))
    assert [found(r) for r in runs] == [case.found for case in CASES]
