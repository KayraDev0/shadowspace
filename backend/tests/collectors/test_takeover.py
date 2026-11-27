from typing import Any

import httpx
import pytest
from pydantic import ValidationError

from app.collectors.base import AssetIn, CollectorResult, CollectorRun, RunStatus, run_collector
from app.collectors.http_collector import Observation
from app.collectors.page_signals import PageSignals
from app.collectors.takeover_analyzer import Service, TakeoverAnalyzer, default_services
from app.models.enums import AssetType
from tests.conftest import ContextFactory
from tests.fakes import Zone

APEX = "example.com"
GITHUB_PAGE = "<h1>404</h1><p>There isn't a GitHub Pages site here.</p>"
S3_PAGE = "<Error><Code>NoSuchBucket</Code></Error>"


def name(label: str, *chain: str, **attributes: Any) -> AssetIn:
    values = {"confidence": "high", "status": "unresolved", "cname_chain": list(chain), "a": []}
    return AssetIn(
        type=AssetType.SUBDOMAIN, value=f"{label}.{APEX}", attributes={**values, **attributes}
    )


def page(label: str, body: str) -> Observation:
    host = f"{label}.{APEX}"
    return Observation(f"https://{host}/", host, 404, httpx.Headers(), PageSignals(), body)


async def analyse(
    make_context: ContextFactory,
    *names: AssetIn,
    zone: Zone | None = None,
    pages: tuple[Observation, ...] = (),
) -> CollectorRun:
    ctx = make_context(zone=zone or {})
    ctx.results["subdomain_dns"] = CollectorResult(assets=list(names))
    ctx.results["http"] = CollectorResult(artifacts={"observations": pages})
    run = await run_collector(TakeoverAnalyzer(), ctx)
    assert run.status is RunStatus.DONE, run.result.errors
    return run


def states(run: CollectorRun) -> dict[str, tuple[str, str | None]]:
    return {
        entry["host"].removesuffix(f".{APEX}"): (state, entry["service"])
        for state in ("claimable", "dangling", "fingerprint")
        for entry in run.result.raw[state]["names"]
    }


async def test_dangling_cname_to_a_claimable_service(make_context: ContextFactory) -> None:
    run = await analyse(make_context, name("shop", "shop-prod.azurewebsites.net"))

    assert states(run) == {"shop": ("claimable", "Azure App Service")}
    (entry,) = run.result.raw["claimable"]["names"]
    assert (entry["target"], entry["evidence"]) == ("shop-prod.azurewebsites.net", "nxdomain")
    (asset,) = run.result.assets
    assert asset.attributes["takeover"]["state"] == "claimable"


@pytest.mark.parametrize(
    ("target", "service"),
    [
        ("d1234.cloudfront.net", "Amazon CloudFront"),
        ("gone.unknown-saas-example.net", None),
        # A look-alike of a known service is not that service.
        ("azurewebsites.net.example.org", None),
    ],
)
async def test_only_dangling(
    target: str, service: str | None, make_context: ContextFactory
) -> None:
    run = await analyse(make_context, name("old", target))
    assert states(run) == {"old": ("dangling", service)}


async def test_broken_end_of_a_longer_chain(make_context: ContextFactory) -> None:
    chain = ("edge.cdn.test", "app.herokuapp.com", "gone.azurewebsites.net")
    run = await analyse(make_context, name("chain", *chain))
    (entry,) = run.result.raw["claimable"]["names"] or run.result.raw["dangling"]["names"]
    assert entry["target"] == "gone.azurewebsites.net"


@pytest.mark.parametrize(
    "records",
    [
        # The target exists but has no address: not NXDOMAIN.
        {"empty.azurewebsites.net": {}},
        {"empty.azurewebsites.net": {"A": "TIMEOUT"}},
    ],
)
async def test_existing_or_unknown_target_is_not_dangling(
    records: Zone, make_context: ContextFactory
) -> None:
    run = await analyse(make_context, name("shop", "empty.azurewebsites.net"), zone=records)
    assert states(run) == {}
    failed = records["empty.azurewebsites.net"].get("A") == "TIMEOUT"
    assert run.result.warnings == (["takeover_dns_failures|count=1"] if failed else [])


@pytest.mark.parametrize(
    "asset",
    [
        name("self", f"gone.{APEX}"),
        name("back", "edge.cdn.test", f"gone.{APEX}"),
        name("plain"),
        name("low", "gone.azurewebsites.net", confidence="low"),
    ],
)
async def test_no_candidate(asset: AssetIn, make_context: ContextFactory) -> None:
    run = await analyse(make_context, asset)
    assert states(run) == {}


@pytest.mark.parametrize(
    ("target", "body", "service"),
    [
        ("org.github.io", GITHUB_PAGE, "GitHub Pages"),
        ("files.s3.eu-west-1.amazonaws.com", S3_PAGE, "AWS S3"),
        ("files.s3.amazonaws.com", S3_PAGE, "AWS S3"),
        ("files.s3-website-us-east-1.amazonaws.com", S3_PAGE, "AWS S3"),
    ],
)
async def test_provider_page_without_nxdomain(
    target: str, body: str, service: str, make_context: ContextFactory
) -> None:
    resolved = name("docs", target, status="resolved", a=["93.184.215.14"])
    run = await analyse(make_context, resolved, pages=(page("docs", body),))
    assert states(run) == {"docs": ("fingerprint", service)}


@pytest.mark.parametrize(
    ("target", "pages"),
    [
        # Healthy page.
        ("org.github.io", (page("docs", "<h1>Docs</h1>"),)),
        # Nothing was fetched for this host.
        ("org.github.io", (page("other", GITHUB_PAGE),)),
        # The text alone means nothing without the matching CNAME.
        ("host.unknown.test", (page("docs", GITHUB_PAGE),)),
        # This service only counts when its target does not exist.
        ("app.azurewebsites.net", (page("docs", GITHUB_PAGE),)),
    ],
)
async def test_fingerprint_needs_both_cname_and_page(
    target: str, pages: tuple[Observation, ...], make_context: ContextFactory
) -> None:
    resolved = name("docs", target, status="resolved", a=["93.184.215.14"])
    assert states(await analyse(make_context, resolved, pages=pages)) == {}


async def test_one_candidate_per_wildcard_target(make_context: ContextFactory) -> None:
    names = [name(f"r{i}", "gone.azurewebsites.net", status="wildcard") for i in range(5)]
    run = await analyse(make_context, *names)
    assert list(states(run)) == ["r0"]


async def test_every_fetched_wildcard_name_is_matched(make_context: ContextFactory) -> None:
    names = [
        name(label, "org.github.io", status="wildcard", a=["93.184.215.14"])
        for label in ("aaa", "docs", "wiki")
    ]
    pages = (page("docs", GITHUB_PAGE), page("wiki", GITHUB_PAGE))
    run = await analyse(make_context, *names, pages=pages)
    assert list(states(run)) == ["docs", "wiki"]


async def test_investigated_name_itself(make_context: ContextFactory) -> None:
    ctx = make_context(
        domain=f"shop.{APEX}", zone={f"shop.{APEX}": {"CNAME": ["gone.azurewebsites.net."]}}
    )
    ctx.results["subdomain_dns"] = CollectorResult()
    run = await run_collector(TakeoverAnalyzer(), ctx)
    assert run.result.raw["claimable"]["count"] == 1
    assert run.result.assets[0].type is AssetType.DOMAIN


async def test_runs_without_any_http_result(make_context: ContextFactory) -> None:
    ctx = make_context(zone={})
    ctx.results["subdomain_dns"] = CollectorResult(assets=[name("a", "x.azurewebsites.net")])
    run = await run_collector(TakeoverAnalyzer(), ctx)
    assert run.result.raw["claimable"]["count"] == 1


async def test_nothing_to_examine(make_context: ContextFactory) -> None:
    run = await analyse(make_context)
    assert run.result.raw["checked"] is None


def test_service_data_is_valid() -> None:
    assert len({s.service for s in default_services()}) == len(default_services())


@pytest.mark.parametrize(
    "entry",
    [
        {"cname": r"github\.io$", "requires_nxdomain": True},
        {"cname": r"\.github\.io", "requires_nxdomain": True},
        {"cname": r"\.github\.io$", "requires_nxdomain": False},
    ],
)
def test_loose_or_useless_service_entries_are_rejected(entry: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        Service.model_validate({"service": "x", "status": "vulnerable", **entry})
