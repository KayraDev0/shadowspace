"""Badly encoded links in web archives must not turn into subdomains of their own."""

from collections.abc import Iterator

import pytest
import respx

from app.collectors.base import Discoveries, run_collector
from app.collectors.hostname_cleanup import decode_repeatedly, find_residue, url_hostname
from app.collectors.wayback_collector import WaybackCollector
from app.models.enums import AssetType
from tests.conftest import ContextFactory
from tests.fakes import MemoryCache, fixture_text
from tests.sources import SOURCE_URLS


@pytest.fixture
def router() -> Iterator[respx.MockRouter]:
    with respx.mock(assert_all_called=False) as router:
        yield router


def full(*labels: str) -> list[str]:
    return [f"{label}.example.com" for label in labels]


@pytest.mark.parametrize(
    ("url", "host"),
    [
        ("http://%2Fwww.example.com/", "www.example.com"),
        ("http://%25252fwww.example.com/x", "www.example.com"),
        ("http%3A%2F%2Fwww.example.com%2Fa", "www.example.com"),
        ("http://%255Cwww.example.com/", "www.example.com"),
        ("https://user@www.example.com:8443/%2Fother.example.org", "www.example.com"),
        ("example.com/robots.txt", "example.com"),
        ("http://[broken", None),
    ],
)
def test_host_is_read_after_decoding(url: str, host: str | None) -> None:
    assert url_hostname(url) == host


def test_decoding_stops_after_five_rounds() -> None:
    assert decode_repeatedly("%2525252541") == "A"
    assert decode_repeatedly("%252525252541") == "%41"


async def test_wayback_decodes_and_keeps_only_ldh_names(
    make_context: ContextFactory, router: respx.MockRouter
) -> None:
    router.get(url__startswith=SOURCE_URLS["wayback"]).respond(
        200, text=fixture_text("wayback/residue.example.com.txt")
    )
    run = await run_collector(WaybackCollector(), make_context())
    found = {a.value for a in run.result.assets if a.type is AssetType.SUBDOMAIN}

    # Encoded variants collapse into the real name while decoding.
    assert set(full("shop", "mail", "cdn", "files")) <= found
    # Underscores, edge hyphens and links encoded more than five times over are rejected.
    assert not [n for n in found if "_" in n or n.startswith("-") or "-." in n or "%" in n]
    assert not [n for n in found if "too-deep" in n]


async def test_only_apex_urls_is_not_a_broken_response(
    make_context: ContextFactory, router: respx.MockRouter
) -> None:
    router.get(url__startswith=SOURCE_URLS["wayback"]).respond(200, text="http://example.com/")
    run = await run_collector(WaybackCollector(), make_context())
    assert (run.result.errors, run.result.warnings) == ([], [])


async def test_old_cache_entries_are_not_reused(
    make_context: ContextFactory, router: respx.MockRouter
) -> None:
    cache = MemoryCache()
    await cache.set("wayback", "example.com", full("2fstale"))
    router.get(url__startswith=SOURCE_URLS["wayback"]).respond(200, text="http://www.example.com/")
    run = await run_collector(WaybackCollector(), make_context(cache=cache))
    assert run.result.raw == {"found": 1, "cached": False, "answered": True}
    assert await cache.get("wayback.v3", "example.com") == [f"{full('www')[0]} 1"]


async def test_distinct_archived_urls_are_counted_and_cached(
    make_context: ContextFactory, router: respx.MockRouter
) -> None:
    cache = MemoryCache()
    lines = [
        "http://busy.example.com/a",
        "http://busy.example.com/b",
        "https://BUSY.example.com:443/c",
        "http://rare.example.com/",
    ]
    router.get(url__startswith=SOURCE_URLS["wayback"]).respond(200, text="\n".join(lines))
    for cached in (False, True):
        run = await run_collector(WaybackCollector(), make_context(cache=cache))
        assert run.result.raw == {"found": 2, "cached": cached, "answered": True}
        counts = {
            a.value.split(".")[0]: a.attributes["archived_urls"]
            for a in run.result.assets
            if "archived_urls" in a.attributes
        }
        assert counts == {"busy": 3, "rare": 1}


def archived(*labels: str) -> dict[str, list[str]]:
    return {name: ["wayback"] for name in full(*labels)}


@pytest.mark.parametrize(
    ("leftover", "original"),
    [
        ("2ftestphp", "testphp"),
        ("5cwww", "www"),
        ("253dtestasp", "testasp"),
        ("25252fwww", "www"),
        ("3testphp", "testphp"),
        ("u002fwww", "www"),
        ("3awww", "www"),
    ],
)
def test_leftover_of_a_known_name_is_removed(leftover: str, original: str) -> None:
    report = find_residue(archived(leftover, original))
    assert report.removed == {full(leftover)[0]: full(original)[0]}
    assert report.suspicious == frozenset()


@pytest.mark.parametrize("leftover", ["2ftestphp", "5cwww", "253dtestasp", "25252fwww"])
def test_leftover_without_an_original_is_only_marked(leftover: str) -> None:
    report = find_residue(archived(leftover))
    assert (report.removed, report.suspicious) == ({}, frozenset(full(leftover)))


@pytest.mark.parametrize("label", ["3testphp", "3cx", "2fa", "25", "2500", "www", "s3"])
def test_ordinary_names_are_left_alone(label: str) -> None:
    # `a` exists, but one character is too little to call `2fa` a copy of it.
    report = find_residue(archived(label, "a"))
    assert (report.removed, report.suspicious) == ({}, frozenset())


def test_a_name_another_source_knows_is_real() -> None:
    names = {**archived("live"), full("25live")[0]: ["crtsh", "wayback"]}
    report = find_residue(names)
    assert (report.removed, report.suspicious) == ({}, frozenset())


def test_the_original_may_come_from_another_source() -> None:
    names = {**archived("2ftestphp"), full("testphp")[0]: ["hackertarget"]}
    assert find_residue(names).removed == {full("2ftestphp")[0]: full("testphp")[0]}


def test_chains_point_at_the_name_that_is_kept() -> None:
    report = find_residue(archived("25252fwww", "2f5cwww", "5cwww", "www"))
    assert set(report.removed.values()) == set(full("www"))


def test_discoveries_drop_leftovers() -> None:
    discoveries = Discoveries()
    for name in full("2ftestphp", "testphp", "2fghost"):
        discoveries.add(name, "wayback")
    discoveries.clean_residue()
    discoveries.clean_residue()  # harmless to repeat
    assert list(discoveries.snapshot()) == full("2fghost", "testphp")
    assert list(discoveries.discarded) == full("2ftestphp")
    assert discoveries.encoding_suspects == frozenset(full("2fghost"))


async def test_recorded_leftovers_end_up_as_one_name_each(
    make_context: ContextFactory, router: respx.MockRouter
) -> None:
    router.get(url__startswith=SOURCE_URLS["wayback"]).respond(
        200, text=fixture_text("wayback/residue.example.com.txt")
    )
    ctx = make_context()
    run = await run_collector(WaybackCollector(), ctx)
    for asset in run.result.assets:
        if asset.type is AssetType.SUBDOMAIN:
            ctx.discoveries.add(asset.value, "wayback")
    ctx.discoveries.clean_residue()

    assert {name: noise.related for name, noise in ctx.discoveries.discarded.items()} == {
        f"{leftover}.example.com": f"{original}.example.com"
        for leftover, original in (
            ("25252fwww", "www"),
            ("253dtestasp", "testasp"),
            ("2ftestphp", "testphp"),
            ("3testphp", "testphp"),
            ("5cwww", "www"),
        )
    }
    assert ctx.discoveries.encoding_suspects == frozenset(full("2fghost"))
    assert set(full("2fa", "3cx", "www", "testphp", "testasp")) <= set(ctx.discoveries.snapshot())
