import asyncio
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from app.collectors.base import CollectorResult, CollectorRun, RunStatus, run_collector
from app.collectors.http_collector import (
    MAX_REQUESTS_PER_HOST,
    HttpCollector,
    parse_cookie,
)
from app.collectors.page_signals import parse_html
from app.collectors.targets_collector import Host
from app.core.config import Settings
from app.core.gate import AddressGate
from app.core.http import GuardedTransport, InspectionClient
from app.models.enums import AssetType
from tests.conftest import ContextFactory
from tests.fakes import fixture_text

APEX = "example.com"
WWW = "www.example.com"
HOME = fixture_text("http/home.html")
SECURITY_TXT = "Contact: mailto:security@example.com\nExpires: 2027-01-01T00:00:00Z\n"
SECURE_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=()",
}

Reply = httpx.Response | Exception | Callable[[httpx.Request], httpx.Response]


class Site:
    """URL -> reply. Unknown URLs answer 404."""

    def __init__(self, routes: dict[str, Reply]) -> None:
        self.routes = routes
        self.requested: list[str] = []

    def handle(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        self.requested.append(url)
        reply = self.routes.get(url, httpx.Response(404))
        if isinstance(reply, Exception):
            raise reply
        if callable(reply):
            return reply(request)
        return httpx.Response(reply.status_code, headers=reply.headers, content=reply.content)


def html(body: str = HOME, **headers: str) -> httpx.Response:
    return httpx.Response(200, headers={"Content-Type": "text/html", **headers}, text=body)


def redirect(location: str, status: int = 301, **headers: str) -> httpx.Response:
    return httpx.Response(status, headers={"Location": location, **headers})


def good_site(host: str = APEX) -> dict[str, Reply]:
    return {
        f"http://{host}/": redirect(f"https://{host}/"),
        f"https://{host}/": httpx.Response(
            200, headers={"Content-Type": "text/html", **SECURE_HEADERS}, text=HOME
        ),
        f"https://{host}/.well-known/security.txt": httpx.Response(
            200, headers={"Content-Type": "text/plain; charset=utf-8"}, text=SECURITY_TXT
        ),
    }


def bad_site(host: str = APEX) -> dict[str, Reply]:
    page = httpx.Response(
        200,
        headers=[
            ("Content-Type", "text/html"),
            ("Server", "Apache/2.4.41 (Ubuntu)"),
            ("X-Powered-By", "PHP/7.4.3"),
            ("Set-Cookie", "PHPSESSID=super-secret-value; path=/"),
            ("Set-Cookie", "safe=1; Secure; HttpOnly; SameSite=Lax"),
        ],
        text=HOME,
    )
    return {f"http://{host}/": page, f"https://{host}/": page}


def targets(*names: str) -> CollectorResult:
    hosts = tuple(Host(name, AssetType.SUBDOMAIN, ("93.184.215.14",)) for name in names)
    return CollectorResult(artifacts={"hosts": hosts})


async def collect(
    make_context: ContextFactory,
    transport: httpx.AsyncBaseTransport,
    *names: str,
    collector: HttpCollector | None = None,
    **settings: Any,
) -> CollectorRun:
    client = InspectionClient(
        Settings(http_rate_per_s=1000, http_burst=1000, **settings), AddressGate(), transport
    )
    ctx = make_context(inspect=client)
    ctx.results["targets"] = targets(*(names or (APEX,)))
    return await run_collector(collector or HttpCollector(), ctx)


async def scan(make_context: ContextFactory, site: Site, *names: str) -> CollectorRun:
    run = await collect(make_context, httpx.MockTransport(site.handle), *names)
    assert run.status is RunStatus.DONE, run.result.errors
    assert run.result.errors == []
    return run


def problems(run: CollectorRun) -> set[str]:
    return {
        key
        for key, value in run.result.raw.items()
        if isinstance(value, dict) and value.get("count")
    }


async def test_well_configured_host_costs_three_requests(make_context: ContextFactory) -> None:
    site = Site(good_site())
    run = await scan(make_context, site)

    assert sorted(site.requested) == [
        f"http://{APEX}/",
        f"https://{APEX}/",
        f"https://{APEX}/.well-known/security.txt",
    ]
    assert problems(run) == set()
    (record,) = run.result.raw["hosts"]
    assert (record["status"], record["title"]) == (200, "Example & Co — Home")
    assert record["http"]["upgrades_to_https"] is True
    assert record["security_headers"]["referrer-policy"] == "no-referrer"
    assert record["security_txt"]["present"] is True
    assert set(record["checks"].values()) == {False}
    (asset,) = run.result.assets
    assert asset.attributes["http"]["status"] == 200


async def test_weak_host_reports_every_problem_without_secrets(
    make_context: ContextFactory,
) -> None:
    run = await scan(make_context, Site(bad_site()))

    assert problems(run) == {
        "no_https_redirect",
        "missing_hsts",
        "missing_csp",
        "missing_frame_protection",
        "missing_nosniff",
        "missing_security_txt",
        "insecure_cookies",
        "version_leak",
    }
    assert run.result.raw["insecure_cookies"]["names"] == [
        {"host": APEX, "cookies": [{"name": "PHPSESSID", "missing": ["Secure", "HttpOnly"]}]}
    ]
    assert run.result.raw["version_leak"]["names"][0]["headers"] == {
        "server": "Apache/2.4.41 (Ubuntu)",
        "x-powered-by": "PHP/7.4.3",
    }
    stored = run.result.model_dump_json()
    assert "super-secret-value" not in stored
    assert "<h1>" not in stored


async def test_server_name_without_a_version_is_not_a_leak(make_context: ContextFactory) -> None:
    routes = good_site()
    routes[f"https://{APEX}/"] = html(Server="cloudflare", **SECURE_HEADERS)
    run = await scan(make_context, Site(routes))
    assert problems(run) == set()


async def test_redirect_chain_is_followed_and_never_repeated(
    make_context: ContextFactory,
) -> None:
    routes = good_site(WWW)
    routes[f"http://{APEX}/"] = redirect(f"https://{APEX}/")
    routes[f"https://{APEX}/"] = redirect(
        f"https://{WWW}/", **{"Strict-Transport-Security": "max-age=100"}
    )
    routes[f"https://{APEX}/.well-known/security.txt"] = redirect(
        f"https://{WWW}/.well-known/security.txt"
    )
    site = Site(routes)

    run = await scan(make_context, site, APEX, WWW)

    assert len(site.requested) == len(set(site.requested)) == 6
    records = {r["host"]: r for r in run.result.raw["hosts"]}
    assert records[APEX]["url"] == f"https://{WWW}/"
    assert records[APEX]["status"] == 200
    # The page headers belong to www and are judged there only.
    assert records[APEX]["checks"]["missing_csp"] is None
    assert records[APEX]["checks"]["missing_hsts"] is False
    assert records[APEX]["checks"]["missing_security_txt"] is False
    assert records[WWW]["checks"]["missing_csp"] is False
    assert problems(run) == set()


@pytest.mark.parametrize(
    "location",
    [
        "https://login.other.test/start?token=abc",
        "https://example.com.evil.test/",
        "https://93.184.215.14/",
        "https://[::1]/",
        "http://169.254.169.254/latest/meta-data/",
        "https://example.com:8443/",
        "ftp://example.com/",
    ],
)
async def test_redirect_out_of_scope_is_recorded_not_followed(
    location: str, make_context: ContextFactory
) -> None:
    site = Site({f"http://{APEX}/": redirect(location), f"https://{APEX}/": redirect(location)})
    run = await scan(make_context, site)

    assert all(url.startswith((f"http://{APEX}/", f"https://{APEX}/")) for url in site.requested)
    (record,) = run.result.raw["hosts"]
    assert record["https"]["stop"] == "out_of_scope"
    assert record["https"]["external_redirect"]
    assert "token" not in run.result.model_dump_json()
    assert record["title"] is None
    assert record["checks"]["missing_csp"] is None


async def test_at_most_three_redirects_and_six_requests(make_context: ContextFactory) -> None:
    def endless(request: httpx.Request) -> httpx.Response:
        step = int(request.url.path.strip("/") or 0)
        return redirect(f"{request.url.scheme}://{APEX}/{step + 1}")

    class Endless(Site):
        def handle(self, request: httpx.Request) -> httpx.Response:
            self.requested.append(str(request.url))
            return endless(request)

    site = Endless({})
    run = await scan(make_context, site)

    assert len(site.requested) == MAX_REQUESTS_PER_HOST
    (record,) = run.result.raw["hosts"]
    assert record["http"]["stop"] == "redirect_limit"
    assert len([u for u in site.requested if u.startswith("http://")]) == 4
    assert record["https"]["stop"] == "budget"
    assert record["checks"]["no_https_redirect"] is None


async def test_redirect_loop(make_context: ContextFactory) -> None:
    site = Site({f"http://{APEX}/": redirect("/"), f"https://{APEX}/": redirect("/")})
    run = await scan(make_context, site)
    assert run.result.raw["hosts"][0]["https"]["stop"] == "loop"
    assert site.requested.count(f"https://{APEX}/") == 1


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(200, headers={"Content-Type": "text/html"}, text="<p>soft 404</p>"),
        httpx.Response(200, headers={"Content-Type": "text/plain"}, text="nothing here"),
        httpx.Response(410),
    ],
)
async def test_security_txt_absent(response: httpx.Response, make_context: ContextFactory) -> None:
    routes = good_site()
    routes[f"https://{APEX}/.well-known/security.txt"] = response
    run = await scan(make_context, Site(routes))
    assert problems(run) == {"missing_security_txt"}


@pytest.mark.parametrize("status", [403, 500])
async def test_security_txt_unknown(status: int, make_context: ContextFactory) -> None:
    routes = good_site()
    routes[f"https://{APEX}/.well-known/security.txt"] = httpx.Response(status)
    run = await scan(make_context, Site(routes))
    assert problems(run) == set()


async def test_empty_answers(make_context: ContextFactory) -> None:
    site = Site({f"http://{APEX}/": httpx.Response(204), f"https://{APEX}/": httpx.Response(200)})
    run = await scan(make_context, site)
    (record,) = run.result.raw["hosts"]
    assert record["title"] is None
    # No content type: not a page, so no page policy is expected.
    assert record["checks"]["missing_csp"] is None


@pytest.mark.parametrize(
    "error",
    [
        httpx.ConnectTimeout("slow"),
        httpx.ConnectError("refused"),
        httpx.RemoteProtocolError("garbage"),
        httpx.ReadError("reset"),
    ],
)
async def test_unreachable_or_broken_host(error: Exception, make_context: ContextFactory) -> None:
    site = Site({f"http://{APEX}/": error, f"https://{APEX}/": error})
    run = await scan(make_context, site)

    (record,) = run.result.raw["hosts"]
    assert record["reachable"] is False
    assert record["https"]["error"] == type(error).__name__
    assert run.result.raw["checked"] is None
    assert problems(run) == set()
    # Nothing answers on HTTPS, so security.txt is not requested.
    assert len(site.requested) == 2
    assert run.result.warnings == ["http_no_answer|count=1"]


async def test_garbled_headers_and_bodies(make_context: ContextFactory) -> None:
    page = httpx.Response(
        200,
        headers=[
            ("Content-Type", "text/html; charset=zip"),
            ("Set-Cookie", "no-equals-sign"),
            ("Strict-Transport-Security", "max-age=abc"),
        ],
        content=b"\xff\xfe<title>ok\x00</title><![if<<<",
    )
    broken = httpx.Response(302, headers={"Location": "http://example.com:abc/"})
    site = Site({f"http://{APEX}/": broken, f"https://{APEX}/": page})
    run = await scan(make_context, site)
    (record,) = run.result.raw["hosts"]
    assert record["http"]["stop"] == "error"
    assert record["checks"]["missing_hsts"] is True
    assert record["cookies"] == []


async def test_body_is_cut_at_the_size_limit(make_context: ContextFactory) -> None:
    body = "<title>big</title>" + "x" * 10_000
    site = Site({f"https://{APEX}/": html(body)})
    run = await collect(
        make_context, httpx.MockTransport(site.handle), http_max_response_bytes=1000
    )
    assert run.result.raw["hosts"][0]["title"] == "big"
    assert len(run.result.artifacts["observations"][-1].snippet) == 1000


@pytest.mark.parametrize("address", ["127.0.0.1", "10.0.0.8", "169.254.169.254"])
async def test_ssrf_rebinding_is_blocked_at_connect_time(
    address: str, make_context: ContextFactory
) -> None:
    async def rebound(host: str, port: int) -> list[str]:
        return [address]

    reached: list[str] = []

    def inner() -> httpx.MockTransport:
        def handle(request: httpx.Request) -> httpx.Response:
            reached.append(str(request.url))
            return httpx.Response(200)

        return httpx.MockTransport(handle)

    transport = GuardedTransport(resolve=rebound, inner_factory=inner)
    run = await collect(make_context, transport)
    assert reached == []
    assert run.result.raw["hosts"][0]["https"]["stop"] == "blocked"


async def test_time_budget_keeps_finished_hosts(make_context: ContextFactory) -> None:
    class Slow(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            if request.url.host == WWW:
                await asyncio.Event().wait()
            return httpx.Response(200)

    run = await collect(make_context, Slow(), APEX, WWW, collector=HttpCollector(budget_s=0.2))
    assert run.status is RunStatus.DONE
    assert [r["host"] for r in run.result.raw["hosts"]] == [APEX]
    assert "contact_incomplete|checked=1|total=2" in run.result.warnings


async def test_links_and_forms_are_never_requested(make_context: ContextFactory) -> None:
    site = Site(good_site())
    await scan(make_context, site)
    assert not [url for url in site.requested if "admin" in url or "login" in url]


async def test_skipped_where_nothing_may_be_contacted(make_context: ContextFactory) -> None:
    ctx = make_context()
    ctx.results["targets"] = targets(APEX)
    run = await run_collector(HttpCollector(), ctx)
    assert run.status is RunStatus.SKIPPED


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        ("a=1; secure; HTTPONLY; samesite=None", ("a", True, True, "None")),
        ("b=; Path=/", ("b", False, False, None)),
        ("=value", None),
        ("", None),
    ],
)
def test_cookie_flags(header: str, expected: tuple[Any, ...] | None) -> None:
    cookie = parse_cookie(header)
    assert (cookie and tuple(cookie.values())) == expected


def test_html_signals() -> None:
    signals = parse_html(HOME)
    assert signals.generators == ("WordPress 6.4.2",)
    assert signals.scripts[0] == "/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"
    assert signals.stylesheets == ("/wp-content/themes/example/style.css?ver=6.4.2",)


async def test_a_plain_http_page_has_its_headers_and_cookies_judged_but_not_hsts(
    make_context: ContextFactory,
) -> None:
    routes = {
        f"http://{APEX}/": html(**{"Set-Cookie": "sid=1"}),
        f"https://{APEX}/": httpx.ConnectError("refused"),
        f"https://{APEX}/.well-known/security.txt": httpx.ConnectError("refused"),
    }
    run = await scan(make_context, Site(routes))
    (record,) = run.result.raw["hosts"]
    checks = record["checks"]
    judged = ("missing_csp", "missing_frame_protection", "missing_nosniff")
    assert [checks[key] for key in judged] == [True, True, True]
    assert (checks["missing_hsts"], checks["missing_security_txt"]) == (None, None)
    assert run.result.raw["insecure_cookies"]["names"][0]["cookies"][0]["name"] == "sid"
