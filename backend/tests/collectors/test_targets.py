import asyncio

import pytest

from app.collectors.base import AssetIn, CollectorResult, RunStatus, run_collector
from app.collectors.name_ranking import pattern_of, source_families
from app.collectors.targets_collector import (
    Contact,
    Host,
    Selection,
    TargetsCollector,
    WildcardGroup,
    for_each_host,
    known_addresses,
    pattern_summary,
    select_hosts,
    selected_hosts,
)
from app.models.enums import AssetType
from tests.conftest import ContextFactory
from tests.fakes import Zone

IP = "93.184.215.14"
OTHER = "93.184.215.15"
APEX = "example.com"


def host(name: str, *addresses: str, **kwargs: object) -> Host:
    return Host(f"{name}.{APEX}", AssetType.SUBDOMAIN, addresses or (IP,), **kwargs)  # type: ignore[arg-type]


def names(hosts: tuple[Host, ...]) -> list[str]:
    return [h.name.removesuffix(f".{APEX}") for h in hosts]


def test_priority_order() -> None:
    candidates = [
        host("represented", "93.184.215.99", wildcard=True, sources=("wayback",)),
        host("single", wildcard=True, sources=("certspotter",)),
        host("own", sources=("wayback",)),
        host("multi", wildcard=True, sources=("crtsh", "hackertarget")),
        host("www", sources=("wayback",)),
        Host(APEX, AssetType.DOMAIN, (IP,)),
    ]
    selection = select_hosts(candidates, APEX, APEX, limit=10)
    assert names(selection.hosts) == [APEX, "www", "multi", "own", "single", "represented"]


@pytest.mark.parametrize(
    ("sources", "families"),
    [
        (("crtsh", "certspotter", "wayback"), 1),
        (("crtsh", "otx"), 2),
        (("hackertarget", "subfinder"), 2),
        (("wayback",), 0),
        ((), 0),
    ],
)
def test_independent_sources(sources: tuple[str, ...], families: int) -> None:
    assert len(source_families(sources)) == families


def test_limit_cuts_from_the_end() -> None:
    candidates = [
        host("aaa", wildcard=True, sources=("wayback",)),
        host("zzz", wildcard=True, sources=("hackertarget",)),
        host("www"),
    ]
    selection = select_hosts(candidates, APEX, APEX, limit=2)
    assert names(selection.hosts) == ["www", "zzz"]
    assert selection.contact[f"aaa.{APEX}"] is Contact.OVER_LIMIT


def numbered(prefix: str, count: int, *addresses: str, **kwargs: object) -> list[Host]:
    kwargs.setdefault("sources", ("hackertarget",))
    return [host(f"{prefix}{i}", *addresses, **kwargs) for i in range(count)]


@pytest.mark.parametrize(
    ("name", "pattern"),
    [
        ("wowmoarhost12.example.com", "wowmoarhost#.example.com"),
        ("node-03.example.com", "node-#.example.com"),
        ("a1b22.eu1.example.com", "a#b#.eu1.example.com"),
        ("www.example.com", "www.example.com"),
    ],
)
def test_pattern(name: str, pattern: str) -> None:
    assert pattern_of(name) == pattern


def test_a_pattern_takes_three_places_until_everyone_had_a_chance() -> None:
    candidates = [
        *numbered("node-", 50),
        *(host(name, sources=("hackertarget",)) for name in ("shop", "vpn", "zulu")),
    ]
    selection = select_hosts(candidates, APEX, APEX, limit=6)
    chosen = names(selection.hosts)
    assert {"shop", "vpn", "zulu"} <= set(chosen)
    assert sum(n.startswith("node-") for n in chosen) == 3


def test_left_over_places_go_to_the_pattern() -> None:
    selection = select_hosts([*numbered("node-", 50), host("shop")], APEX, APEX, limit=10)
    assert len(selection.hosts) == 10
    assert "shop" in names(selection.hosts)


def test_better_ranked_names_represent_their_pattern() -> None:
    candidates = [*numbered("node-", 20), host("node-99", sources=("hackertarget", "otx"))]
    selection = select_hosts(candidates, APEX, APEX, limit=3)
    assert "node-99" in names(selection.hosts)


def test_every_address_gets_a_host() -> None:
    candidates = [
        *(host(f"app{c}", IP, sources=("hackertarget", "otx")) for c in "abcdefgh"),
        host("lonely", OTHER, wildcard=True, sources=("hackertarget",)),
    ]
    selection = select_hosts(candidates, APEX, APEX, limit=3)
    assert "lonely" in names(selection.hosts)
    assert len(selection.hosts) == 3


def test_address_diversity_may_exceed_a_pattern() -> None:
    candidates = [
        host(f"node-{i}", f"93.184.215.{20 + i}", sources=("hackertarget",)) for i in range(5)
    ]
    assert len(select_hosts(candidates, APEX, APEX, limit=5).hosts) == 5


@pytest.mark.parametrize(("limit", "from_certificates"), [(10, 5), (7, 3)])
def test_certificate_only_wildcards_get_at_most_half(limit: int, from_certificates: int) -> None:
    certificate = [
        host(f"c{letter}", wildcard=True, sources=("crtsh", "certspotter"))
        for letter in "abcdefghijklmnop"
    ]
    others = [host(f"h{letter}", wildcard=True, sources=("hackertarget",)) for letter in "abcdefgh"]
    chosen = names(select_hosts([*certificate, *others], APEX, APEX, limit=limit).hosts)
    assert sum(n.startswith("c") for n in chosen) == from_certificates
    assert len(chosen) == limit


def test_the_certificate_share_holds_even_with_free_places() -> None:
    candidates = numbered("cert", 40, wildcard=True, sources=("crtsh",))
    selection = select_hosts(candidates, APEX, APEX, limit=10)
    assert len(selection.hosts) == 5


@pytest.mark.parametrize("extra", [{"wildcard": False}, {"sources": ("crtsh", "wayback")}])
def test_the_certificate_share_only_concerns_certificate_only_wildcards(
    extra: dict[str, object],
) -> None:
    kwargs = {"wildcard": True, "sources": ("crtsh",), **extra}
    candidates = numbered("cert", 40, **kwargs)
    assert len(select_hosts(candidates, APEX, APEX, limit=10).hosts) == 10


def test_pattern_summary() -> None:
    candidates = [*numbered("wowmoarhost", 400), *numbered("node-", 3), host("shop")]
    selection = select_hosts(candidates, APEX, APEX, limit=7)
    assert pattern_summary(selection) == [
        {"pattern": f"wowmoarhost#.{APEX}", "selected": 3, "total": 400}
    ]


def test_investigated_subdomain_comes_before_the_apex() -> None:
    hosts = [Host(APEX, AssetType.DOMAIN, (IP,)), Host(f"shop.{APEX}", AssetType.DOMAIN, (IP,))]
    selection = select_hosts(hosts, f"shop.{APEX}", APEX, limit=1)
    assert [h.name for h in selection.hosts] == [f"shop.{APEX}"]


@pytest.mark.parametrize("source", ["crtsh", "certspotter", "hackertarget", "otx", "subfinder"])
def test_independently_sourced_wildcard_names_are_each_contacted(source: str) -> None:
    candidates = [
        host(name, wildcard=True, sources=(source, "wayback")) for name in ("a", "b", "c")
    ]
    selection = select_hosts(candidates, APEX, APEX, limit=10)
    assert names(selection.hosts) == ["a", "b", "c"]


def weak(name: str, urls: int = 1, **kwargs: object) -> Host:
    kwargs.setdefault("sources", ("wayback",))
    return host(name, wildcard=True, archived_urls=urls, **kwargs)


def states(selection: Selection, state: Contact) -> set[str]:
    return {n.split(".")[0] for n, s in selection.contact.items() if s is state}


@pytest.mark.parametrize("sources", [(), ("cname",)])
def test_names_the_archive_never_saw_only_get_a_representative(sources: tuple[str, ...]) -> None:
    candidates = [weak(n, 0, sources=sources) for n in ("a", "b", "c")]
    selection = select_hosts(candidates, APEX, APEX, limit=100)
    assert names(selection.hosts) == ["a"]
    assert states(selection, Contact.WILDCARD_SKIPPED) == {"b", "c"}
    assert selection.groups == ()


def test_archive_names_are_ranked_by_their_url_count() -> None:
    candidates = [weak("rare", 1), weak("busy", 90), weak("some", 5), host("real")]
    selection = select_hosts(candidates, APEX, APEX, limit=100)
    # The least archived name stands for the wildcard; the others follow by their count.
    assert names(selection.hosts) == ["real", "rare", "busy", "some"]
    (group,) = selection.groups
    assert group == WildcardGroup(APEX, f"rare.{APEX}", (f"busy.{APEX}", f"some.{APEX}"))


def test_every_wildcard_has_its_own_representative() -> None:
    candidates = [
        weak("a.one", zone=f"one.{APEX}"),
        weak("b.one", 5, zone=f"one.{APEX}"),
        weak("a.two", zone=f"two.{APEX}"),
        weak("b.two", 5, zone=f"two.{APEX}"),
    ]
    selection = select_hosts(candidates, APEX, APEX, limit=100)
    assert [(g.zone, g.representative) for g in selection.groups] == [
        (f"one.{APEX}", f"a.one.{APEX}"),
        (f"two.{APEX}", f"a.two.{APEX}"),
    ]


def test_a_fifth_of_the_limit_is_kept_for_weak_wildcard_names() -> None:
    others = [host(f"h{c}", sources=("hackertarget",)) for c in "abcdefghijklmnopqrst"]
    weak_names = [weak(f"w{c}", i + 1) for i, c in enumerate("abcdefgh")]
    selection = select_hosts([*others, *weak_names], APEX, APEX, limit=10)
    assert names(selection.hosts)[-2:] == ["wa", "wh"]
    assert len(states(selection, Contact.OVER_LIMIT)) == 12


def test_places_nobody_else_needs_go_to_weak_wildcard_names() -> None:
    weak_names = [weak(f"w{c}", i + 1) for i, c in enumerate("abcdefgh")]
    selection = select_hosts([host("real"), *weak_names], APEX, APEX, limit=7)
    assert names(selection.hosts) == ["real", "wa", "wh", "wg", "wf", "we", "wd"]
    assert states(selection, Contact.WILDCARD_SKIPPED) == {"wb", "wc"}


def test_junk_names_are_never_contacted() -> None:
    candidates = [weak("junk", 99, junk=True), weak("a"), weak("b", 2)]
    selection = select_hosts(candidates, APEX, APEX, limit=100)
    assert names(selection.hosts) == ["a", "b"]
    assert states(selection, Contact.WILDCARD_SKIPPED) == {"junk"}


def test_www_is_contacted_but_does_not_stand_for_the_wildcard() -> None:
    selection = select_hosts([weak("aaa"), weak("www", 50)], APEX, APEX, limit=10)
    assert names(selection.hosts) == ["www", "aaa"]


def test_any_private_address_excludes_the_host() -> None:
    selection = select_hosts([host("mixed", IP, "10.0.0.1")], APEX, APEX, limit=10)
    assert selection.hosts == ()
    assert selection.contact == {f"mixed.{APEX}": Contact.NON_PUBLIC}


def verification(*entries: tuple[str, dict[str, object]]) -> CollectorResult:
    return CollectorResult(
        assets=[
            AssetIn(type=AssetType.SUBDOMAIN, value=f"{name}.{APEX}", attributes=attributes)
            for name, attributes in entries
        ]
    )


async def test_only_high_confidence_names_with_addresses(make_context: ContextFactory) -> None:
    zone: Zone = {APEX: {"A": [IP]}}
    ctx = make_context(zone=zone, host_limit=2)
    high = {"confidence": "high", "status": "resolved", "a": [OTHER]}
    ctx.results["subdomain_dns"] = verification(
        ("www", high),
        ("two", high),
        ("low", {**high, "confidence": "low"}),
        ("dangling", {"confidence": "high", "status": "unresolved", "cname_chain": ["x.test"]}),
        ("internal", {**high, "a": ["192.168.0.1"]}),
    )

    run = await run_collector(TargetsCollector(), ctx)
    ctx.results["targets"] = run.result

    assert run.status is RunStatus.DONE
    assert [h.name for h in selected_hosts(ctx)] == [APEX, f"www.{APEX}"]
    assert run.result.raw["counts"] == {
        "eligible": 4,
        "selected": 2,
        "wildcard_skipped": 0,
        "over_limit": 1,
        "non_public": 1,
    }
    assert run.result.warnings == ["host_limit|limit=2|skipped=1"]
    assert run.result.raw["address_limit"] == {"selected": 2, "skipped": 0}
    states = {a.value: a.attributes["contact"] for a in run.result.assets}
    assert states[f"two.{APEX}"] == "over_limit"
    assert states[f"internal.{APEX}"] == "non_public"
    assert known_addresses(ctx) == {
        IP: (APEX,),
        OTHER: (f"www.{APEX}", f"two.{APEX}"),
    }


async def test_the_address_limit_says_how_many_were_left_out(
    make_context: ContextFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.collectors.targets_collector.MAX_ADDRESSES", 1)
    ctx = make_context(zone={APEX: {"A": [IP]}})
    high = {"confidence": "high", "status": "resolved", "a": [OTHER]}
    ctx.results["subdomain_dns"] = verification(("two", high))

    run = await run_collector(TargetsCollector(), ctx)

    assert run.result.raw["address_limit"] == {"selected": 1, "skipped": 1}
    assert run.result.warnings == ["address_limit|limit=1"]


async def test_nothing_resolves(make_context: ContextFactory) -> None:
    run = await run_collector(TargetsCollector(), make_context(zone={}))
    assert run.status is RunStatus.DONE
    assert (run.result.raw["selected"], run.result.warnings) == ([], [])


async def test_dns_timeout_is_a_warning(make_context: ContextFactory) -> None:
    run = await run_collector(TargetsCollector(), make_context(zone={"*": {}}))
    assert run.status is RunStatus.DONE
    assert run.result.warnings == [f"target_dns_failed|name={APEX}"]


async def test_for_each_host_keeps_what_finished_within_the_budget(
    make_context: ContextFactory,
) -> None:
    finished: list[str] = []

    async def work(item: Host) -> None:
        if item.name.startswith("slow"):
            await asyncio.Event().wait()
        finished.append(item.name)

    hosts = [host("fast"), host("slow"), host("later")]
    done = await for_each_host(make_context(), hosts, work, concurrency=2, budget_s=0.05)
    assert done == 2
    assert finished == [f"fast.{APEX}", f"later.{APEX}"]
