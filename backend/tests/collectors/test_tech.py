from pathlib import Path

import httpx
import pytest

from app.collectors.base import CollectorResult, RunStatus, run_collector
from app.collectors.http_collector import Observation
from app.collectors.page_signals import PageSignals, parse_html
from app.collectors.targets_collector import Host
from app.collectors.tech_analyzer import (
    TechAnalyzer,
    cpe_data,
    default_fingerprints,
    detect,
    detect_cpes,
    load_fingerprints,
    parse_cpe,
)
from app.models.enums import AssetType, RelationType
from tests.conftest import ContextFactory
from tests.fakes import fixture_text

HOST = "www.example.com"
IP = "93.184.215.14"


def page(
    *headers: tuple[str, str], signals: PageSignals | None = None, host: str = HOST
) -> Observation:
    return Observation(
        f"https://{host}/", host, 200, httpx.Headers(list(headers)), signals or PageSignals(), ""
    )


def versions(observation: Observation) -> dict[str, str | None]:
    return {d.name: d.version for d in detect(observation)}


def test_every_fingerprint_can_match_something() -> None:
    for fingerprint in default_fingerprints():
        assert any(
            (
                fingerprint.headers,
                fingerprint.cookies,
                fingerprint.generator,
                fingerprint.scripts,
                fingerprint.stylesheets,
                fingerprint.cpe,
            )
        ), fingerprint.name


def test_headers_and_cookies_with_versions() -> None:
    found = versions(
        page(
            ("Server", "Apache/2.4.41 (Ubuntu) OpenSSL/1.1.1f"),
            ("X-Powered-By", "PHP/7.4.3"),
            ("Set-Cookie", "PHPSESSID=abc; path=/"),
        )
    )
    assert found == {"Apache HTTP Server": "2.4.41", "OpenSSL": "1.1.1f", "PHP": "7.4.3"}


@pytest.mark.parametrize(
    ("server", "expected"),
    [
        ("nginx", {"nginx": None}),
        ("nginx/1.25.3", {"nginx": "1.25.3"}),
        ("Apache-Coyote/1.1", {"Apache Tomcat": "1.1"}),
        ("cloudflare", {"Cloudflare": None}),
        ("Microsoft-IIS/8.0", {"Microsoft IIS": "8.0"}),
        ("my-nginx-like-thing", {}),
    ],
)
def test_server_header(server: str, expected: dict[str, str | None]) -> None:
    assert versions(page(("Server", server))) == expected


def test_html_signals() -> None:
    found = versions(page(signals=parse_html(fixture_text("http/home.html"))))
    assert found == {"WordPress": "6.4.2", "jQuery": None, "Bootstrap": "5.3.2"}


def test_version_in_a_script_name() -> None:
    signals = PageSignals(scripts=("/js/jquery-1.12.4.min.js",))
    assert versions(page(signals=signals)) == {"jQuery": "1.12.4"}


def test_plain_page_has_nothing() -> None:
    signals = PageSignals(title="WordPress tips", scripts=("/app.js",))
    assert detect(page(("Content-Type", "text/html"), signals=signals)) == []


async def test_assets_and_facts_per_host(make_context: ContextFactory) -> None:
    ctx = make_context()
    ctx.results["targets"] = CollectorResult(
        artifacts={"hosts": (Host(HOST, AssetType.SUBDOMAIN, ("93.184.215.14",)),)}
    )
    ctx.results["http"] = CollectorResult(
        artifacts={
            "observations": (
                page(("Server", "nginx")),
                page(("Server", "nginx/1.25.3")),
                page(("Server", "nginx"), host="other.example.com"),
            )
        }
    )
    run = await run_collector(TechAnalyzer(), ctx)

    assert run.status is RunStatus.DONE
    assert run.result.raw["checked"] == 2
    (nginx,) = run.result.raw["technologies"]
    assert [(h["host"], h["version"]) for h in nginx["hosts"]] == [
        ("other.example.com", None),
        (HOST, "1.25.3"),
    ]
    # Only selected hosts become assets and edges.
    (edge,) = run.result.relations
    assert (edge.type, edge.source.value, edge.target.value) == (RelationType.RUNS, HOST, "nginx")


async def test_nothing_fetched(make_context: ContextFactory) -> None:
    run = await run_collector(TechAnalyzer(), make_context())
    assert run.status is RunStatus.DONE
    assert run.result.raw == {"checked": None, "technologies": []}


@pytest.mark.parametrize(
    "content",
    [
        "- {name: x, category: cms, scripts: ['(']}",
        "- {name: x, category: cms, unknown: 1}",
        "- {name: x, category: cms}\n- {name: x, category: cms}",
    ],
)
def test_broken_fingerprint_files_are_rejected(content: str, tmp_path: Path) -> None:
    (tmp_path / "bad.yaml").write_text(content)
    with pytest.raises(ValueError):
        load_fingerprints(tmp_path)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("cpe:/a:php:php:7.1.26", ("a", "php", "php", "7.1.26")),
        ("cpe:/a:microsoft:asp.net", ("a", "microsoft", "asp.net", None)),
        ("cpe:2.3:a:apache:http_server:2.4.25:*:*", ("a", "apache", "http_server", "2.4.25")),
        ("cpe:2.3:o:debian:debian_linux:*:*", ("o", "debian", "debian_linux", None)),
        ("cpe:/x:a:b", None),
        ("cpe:/a:only", None),
        ("php 7", None),
    ],
)
def test_cpe_parsing(text: str, expected: tuple[str | None, ...] | None) -> None:
    cpe = parse_cpe(text)
    assert (cpe and (cpe.part, cpe.vendor, cpe.product, cpe.version)) == expected


def test_cpe_names_match_the_fingerprints() -> None:
    found = detect_cpes(
        [
            "cpe:/a:microsoft:internet_information_services:8.5",
            "cpe:/a:apache:http_server:2.4.25",
            "cpe:/o:debian:debian_linux",
            "cpe:/a:some_vendor:odd_tool:1.0",
            "cpe:/h:cisco:router",
        ]
    )
    assert [(d.name, d.category, d.version) for d in found] == [
        ("Apache HTTP Server", "web_server", "2.4.25"),
        ("Debian", "operating_system", None),
        ("Microsoft IIS", "web_server", "8.5"),
        ("Some Vendor Odd Tool", "other", "1.0"),
    ]


@pytest.mark.parametrize(
    ("cpe", "name", "category"),
    [
        ("cpe:/a:adobe:dreamweaver", "Adobe Dreamweaver", "developer_tool"),
        ("cpe:/a:microsoft:internet_information_services", "Microsoft IIS", "web_server"),
        ("cpe:/a:openbsd:openssh:7.4", "OpenSSH", "other"),
        ("cpe:/o:linux:linux_kernel", "Linux", "operating_system"),
        # Built from the two parts: the vendor is said once, acronyms stay upper case.
        ("cpe:/a:acme:odd_http_tool", "Acme Odd HTTP Tool", "other"),
        ("cpe:/a:acme:acme_server", "Acme Server", "other"),
        ("cpe:/a:widget:widget", "Widget", "other"),
        ("cpe:/a:widget_project:gadget", "Widget Gadget", "other"),
        ("cpe:/o:acme:acme_os", "Acme OS", "operating_system"),
    ],
)
def test_cpe_display_names(cpe: str, name: str, category: str) -> None:
    (found,) = detect_cpes([cpe])
    assert (found.name, found.category) == (name, category)


def test_the_product_names_file_is_valid_and_does_not_repeat_fingerprints() -> None:
    covered = {key for fingerprint in load_fingerprints() for key in fingerprint.cpe}
    assert cpe_data().products
    assert covered.isdisjoint(cpe_data().products)


def internetdb(*cpes: str) -> CollectorResult:
    record = {"ip": IP, "hosts": [HOST], "host_count": 1, "found": True, "cpes": list(cpes)}
    return CollectorResult(raw={"addresses": [record]})


async def test_http_and_internetdb_are_merged_but_kept_apart(
    make_context: ContextFactory,
) -> None:
    ctx = make_context()
    ctx.results["targets"] = CollectorResult(
        artifacts={"hosts": (Host(HOST, AssetType.SUBDOMAIN, (IP,)),)}
    )
    ctx.results["http"] = CollectorResult(
        artifacts={"observations": (page(("Server", "nginx/1.25.3")),)}
    )
    ctx.results["internetdb"] = internetdb("cpe:/a:nginx:nginx:1.18.0", "cpe:/a:php:php:7.1.26")

    run = await run_collector(TechAnalyzer(), ctx)

    technologies = {t["name"]: t for t in run.result.raw["technologies"]}
    nginx = technologies["nginx"]
    assert nginx["sources"] == ["http", "internetdb"]
    assert [h["version"] for h in nginx["hosts"]] == ["1.25.3"]
    assert [(a["ip"], a["version"]) for a in nginx["addresses"]] == [(IP, "1.18.0")]
    assert technologies["PHP"]["sources"] == ["internetdb"]
    assert technologies["PHP"]["hosts"] == []
    edges = {(r.source.value, r.target.value) for r in run.result.relations}
    # InternetDB speaks about the address, not about a host name.
    assert edges == {(HOST, "nginx"), (IP, "nginx"), (IP, "PHP")}
    (host_asset,) = (a for a in run.result.assets if a.value == HOST)
    assert [(t["name"], t["source"]) for t in host_asset.attributes["technologies"]] == [
        ("nginx", "http"),
        ("PHP", "internetdb"),
        ("nginx", "internetdb"),
    ]


async def test_internetdb_alone_is_enough(make_context: ContextFactory) -> None:
    ctx = make_context()
    ctx.results["internetdb"] = internetdb("cpe:/a:php:php:7.1.26")
    run = await run_collector(TechAnalyzer(), ctx)
    assert run.result.raw["checked"] == 1
    assert [t["name"] for t in run.result.raw["technologies"]] == ["PHP"]
