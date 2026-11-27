"""Noise among archive-only names, modelled on a real scan (domain replaced by example.com)."""

import pytest

from app.collectors.base import Discoveries
from app.collectors.name_noise import NoiseDetector, NoiseReason, damerau_levenshtein
from app.models.enums import AssetType
from tests.collectors.test_subdomain_dns import attributes, verify
from tests.conftest import ContextFactory
from tests.fakes import Zone


def full(label: str) -> str:
    return f"{label}.example.com"


REAL = ("testasp", "testaspnet", "testhtml5", "testphp", "rest", "www")
ZONE: Zone = {full(label): {"A": ["192.0.2.10"]} for label in REAL}

EMBEDDED_DOMAINS = ("bing.com", "freebitco.in", "www.some-hotel.com")
FRAGMENTS = {
    "cdatestasp": "testasp",
    "httestphp": "testphp",
    "httptestphp": "testphp",
    "jabatestphp": "testphp",
    "estphp": "testphp",
    # Also two edits away from `testasp`; being a piece of it is checked first.
    "stasp": "testasp",
}
TYPOS = {
    "tesphp": "testphp",
    "tetphp": "testphp",
    "testpho": "testphp",
    "textphp": "testphp",
    "tetsphp": "testphp",
    "testap": "testasp",
    "testapsnet": "testaspnet",
    "tastasp": "testasp",
}
# `testhtml` is a piece of `testhtml5`.
CUT_OFF = {"testhtml": "testhtml5"}
UNJUDGED = ("ww", "b", "p", "mobile", "intranet")


@pytest.mark.parametrize(
    ("a", "b", "distance"),
    [
        ("testphp", "testphp", 0),
        ("tetsphp", "testphp", 1),  # swapped neighbours count once
        ("testpho", "testphp", 1),
        ("tesphp", "testphp", 1),
        ("tastasp", "testasp", 1),
        ("stasp", "testasp", 2),
        ("", "abc", 3),
        ("abc", "", 3),
        ("kitten", "sitting", 3),
    ],
)
def test_distance(a: str, b: str, distance: int) -> None:
    assert damerau_levenshtein(a, b) == distance


def detector() -> NoiseDetector:
    names = [full(label) for label in REAL]
    return NoiseDetector("example.com", resolved=names, trusted=names)


@pytest.mark.parametrize("label", EMBEDDED_DOMAINS)
def test_another_domain_inside_the_name(label: str) -> None:
    noise = detector().embedded(full(label))
    assert noise is not None
    assert (noise.reason, noise.related) == (NoiseReason.EMBEDDED_DOMAIN, None)


@pytest.mark.parametrize(
    "label",
    [
        "bing.com",
        "freebitco.in",
        "a.some-site.net",
        "charity.org",
        "agency.gov",
        "shop.com.tr",
        "news.co.uk",
        "site.de",
        "site.ru",
    ],
)
def test_classic_endings_mark_an_embedded_domain(label: str) -> None:
    noise = detector().embedded(full(label))
    assert noise is not None
    assert noise.reason is NoiseReason.EMBEDDED_DOMAIN


@pytest.mark.parametrize(
    "label",
    [
        "api.dev",
        "my.app",
        "files.cloud",
        "cdn.online",
        "old.site",
        "chat.api",
        "status.io",
        "bot.ai",
        "bot.com.ai",
        # A suffix with nothing registered under it is just a pair of labels.
        "com.tr",
        "co.uk",
    ],
)
def test_wordlike_endings_are_ordinary_names(label: str) -> None:
    assert detector().embedded(full(label)) is None


async def test_scan_keeps_api_dev_and_discards_other_domains(
    make_context: ContextFactory,
) -> None:
    run = await verify(make_context, ZONE, archive("api.dev", "bing.com", "freebitco.in"))
    # `www` is looked up by every scan; the wildcard of this zone answers it.
    assert set(attributes(run)) - {"www"} == {"api.dev"}
    assert [entry["name"] for entry in run.result.raw["discarded"]["names"]] == [
        full("bing.com"),
        full("freebitco.in"),
    ]


@pytest.mark.parametrize(
    ("label", "related"),
    [
        ("testasp.example.comtestasp", full("testasp")),
        ("www.example.com", full("www")),
        ("xexample.com", None),
    ],
)
def test_the_target_inside_the_name(label: str, related: str | None) -> None:
    noise = detector().embedded(full(label))
    assert noise is not None
    assert (noise.reason, noise.related) == (NoiseReason.EMBEDDED_TARGET, related)


@pytest.mark.parametrize("label", [*REAL, "com", "a.b", "api.internal-tools", "tesphp"])
def test_ordinary_names_are_not_embedded(label: str) -> None:
    assert detector().embedded(full(label)) is None


@pytest.mark.parametrize(("label", "origin"), [*FRAGMENTS.items(), *CUT_OFF.items()])
def test_fragments(label: str, origin: str) -> None:
    noise = detector().suspicious(full(label))
    assert noise is not None
    assert (noise.reason, noise.related) == (NoiseReason.FRAGMENT, full(origin))


@pytest.mark.parametrize(("label", "origin"), TYPOS.items())
def test_typos(label: str, origin: str) -> None:
    noise = detector().suspicious(full(label))
    assert noise is not None
    assert (noise.reason, noise.related) == (NoiseReason.TYPO, full(origin))


@pytest.mark.parametrize(
    "label",
    [
        *UNJUDGED,
        "estp",  # a piece, but too short
        "rst",  # one edit from `rest`, which is too short to compare with
        "best",
        "testphp.old",  # the same first label is neither a piece nor a typo
    ],
)
def test_no_verdict(label: str) -> None:
    assert detector().suspicious(full(label)) is None


def test_typos_are_only_compared_with_resolving_names() -> None:
    names = [full("billing")]
    unconfirmed = NoiseDetector("example.com", resolved=[], trusted=names)
    assert unconfirmed.suspicious(full("biling")) is None


def archive(*labels: str) -> Discoveries:
    found = Discoveries()
    for label in labels:
        found.add(full(label), "wayback")
    return found


async def test_noise_is_discarded_or_marked(make_context: ContextFactory) -> None:
    embedded = (*EMBEDDED_DOMAINS, "testasp.example.comtestasp")
    marked = {**FRAGMENTS, **CUT_OFF, **TYPOS}
    found = archive(*REAL, *embedded, *marked, *UNJUDGED)

    run = await verify(make_context, ZONE, found)

    saved = attributes(run)
    assert set(saved) == {*REAL, *marked, *UNJUDGED}
    assert {a.value for a in run.result.assets if a.type is AssetType.SUBDOMAIN} == {
        full(label) for label in saved
    }
    assert {n for n, item in saved.items() if item.get("suspicious")} == set(marked)
    assert saved["tetsphp"]["suspicion"] == {"reason": "typo", "related": full("testphp")}
    assert saved["estphp"]["suspicion"] == {"reason": "fragment", "related": full("testphp")}

    counts = run.result.raw["counts"]
    assert counts["total"] == len(saved)
    assert counts["suspicious"] == len(marked)
    assert counts["archive_only"] == len(marked) + len(UNJUDGED)
    dropped = run.result.raw["discarded"]
    assert dropped["count"] == len(embedded)
    assert {
        "name": full("testasp.example.comtestasp"),
        "reason": "embedded_target",
        "related": full("testasp"),
    } in dropped["names"]
    assert set(found.discarded) == {full(label) for label in embedded}


@pytest.mark.parametrize("label", ["bing.com", "cdatestasp", "tesphp"])
async def test_resolving_names_are_never_touched(make_context: ContextFactory, label: str) -> None:
    zone: Zone = {**ZONE, full(label): {"A": ["192.0.2.11"]}}
    run = await verify(make_context, zone, archive(*REAL, label))
    assert "suspicious" not in attributes(run)[label]
    assert run.result.raw["discarded"]["count"] == 0


@pytest.mark.parametrize("label", ["bing.com", "cdatestasp", "tesphp"])
async def test_names_from_other_sources_are_never_touched(
    make_context: ContextFactory, label: str
) -> None:
    found = archive(*REAL, label)
    found.add(full(label), "hackertarget")
    run = await verify(make_context, ZONE, found)
    assert "suspicious" not in attributes(run)[label]
    assert run.result.raw["discarded"]["count"] == 0


@pytest.mark.parametrize(
    "records",
    [
        # Unknown is not the same as absent.
        {"CNAME": "TIMEOUT", "A": "TIMEOUT", "AAAA": "TIMEOUT"},
        # A DNS record exists, even though its target is gone.
        {"CNAME": ["gone.example.org."]},
    ],
)
async def test_uncertain_names_are_never_touched(
    make_context: ContextFactory, records: dict[str, object]
) -> None:
    zone = {**ZONE, full("bing.com"): records, full("tesphp"): records}
    run = await verify(make_context, zone, archive(*REAL, "bing.com", "tesphp"))
    saved = attributes(run)
    assert "bing.com" in saved
    assert "suspicious" not in saved["tesphp"]
    assert run.result.raw["discarded"]["count"] == 0


async def test_cname_targets_are_never_discarded(make_context: ContextFactory) -> None:
    zone: Zone = {**ZONE, full("alias"): {"CNAME": [f"{full('bing.com')}."]}}
    found = archive(*REAL, "bing.com")
    found.add(full("alias"), "crtsh")
    run = await verify(make_context, zone, found)
    assert "bing.com" in attributes(run)
    assert run.result.raw["discarded"]["count"] == 0
