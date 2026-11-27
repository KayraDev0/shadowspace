"""Looks at the front page of every selected host, as a browser would. Tier 1.

Per host: `http://host/`, `https://host/` and `https://host/.well-known/security.txt`.
Redirects are followed for at most three steps and only inside the investigated
registrable domain, a host costs at most six requests, and no URL is requested twice in
an investigation. Links are never followed and nothing is submitted.

Page bodies and cookie values are never stored.
"""

import asyncio
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

import httpx

from app.collectors.base import AssetIn, BaseCollector, CollectorResult, InvestigationContext
from app.collectors.page_signals import PARSE_LIMIT, PageSignals, parse_html
from app.collectors.targets_collector import Host, for_each_host
from app.collectors.wildcard_data import contact_hosts, probe_data
from app.core.classic_tls import CLASSIC_GROUP
from app.core.http import InspectionClient, Page, PortError
from app.core.messages import message
from app.core.netguard import ALLOWED_PORTS, BlockedAddressError
from app.core.ports import PortCache, PortState
from app.core.tiers import Tier
from app.core.validation import registrable_domain

MAX_REDIRECTS = 3
MAX_REQUESTS_PER_HOST = 6
SECURITY_TXT_PATH = "/.well-known/security.txt"
# Kept in memory for the fingerprints of dependent analyzers.
_SNIPPET = 64_000
_CONCURRENCY = 10
_MAX_HEADER = 500
_MAX_URL_PATH = 200
_MAX_COOKIES = 30
_REDIRECT_STATUS = frozenset({301, 302, 303, 307, 308})
_CHECKS = (
    "no_https_redirect",
    "missing_hsts",
    "missing_csp",
    "missing_frame_protection",
    "missing_nosniff",
    "missing_security_txt",
)
SECURITY_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
)
_VERSION_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version")
_VERSION = re.compile(r"\d+\.\d+|/v?\d")


class Stop(StrEnum):
    """Why a redirect chain did not end in a normal response."""

    ERROR = "error"
    # Not errors: nothing is listening, or nothing answers, on that port.
    PORT_CLOSED = "port_closed"
    NO_ANSWER = "no_answer"
    BLOCKED = "blocked"
    OUT_OF_SCOPE = "out_of_scope"
    REDIRECT_LIMIT = "redirect_limit"
    LOOP = "loop"
    BUDGET = "budget"


@dataclass(frozen=True)
class Observation:
    """One response. Only parts that analyzers need are kept."""

    url: str
    host: str
    status: int
    headers: httpx.Headers
    signals: PageSignals
    snippet: str
    # See `Page.classic_retry`.
    classic_retry: bool = False
    tls_protocol: str | None = None
    tls_cipher: str | None = None


@dataclass(frozen=True)
class Failure:
    kind: Stop
    detail: str


@dataclass
class Chain:
    responses: list[Observation] = field(default_factory=list)
    # Every redirect target, followed or not, without its query.
    locations: list[str] = field(default_factory=list)
    stop: Stop | None = None
    error: str | None = None
    external: str | None = None

    @property
    def final(self) -> Observation | None:
        """The response that was not a redirect; None when the chain was cut short."""
        return self.responses[-1] if self.stop is None and self.responses else None


def public_url(url: httpx.URL) -> str:
    """Without user, query and fragment: those may carry tokens."""
    port = "" if url.port is None else f":{url.port}"
    host = f"[{url.host}]" if ":" in url.host else url.host
    return f"{url.scheme}://{host}{port}{url.path[:_MAX_URL_PATH]}"


def _decode(page: Page) -> str:
    content_type = page.headers.get("content-type", "")
    match = re.search(r"charset=[\"']?([\w.:-]+)", content_type, re.IGNORECASE)
    body = page.body[:PARSE_LIMIT]
    try:
        return body.decode(match.group(1) if match else "utf-8", errors="replace")
    except (LookupError, ValueError):
        return body.decode("utf-8", errors="replace")


_PORT_STOPS = frozenset({Stop.PORT_CLOSED, Stop.NO_ANSWER})


async def _observe(
    client: InspectionClient, url: httpx.URL, ports: PortCache
) -> Observation | Failure:
    try:
        page = await client.fetch(str(url), ports)
    except PortError as exc:
        stop = Stop.PORT_CLOSED if exc.state is PortState.REFUSED else Stop.NO_ANSWER
        return Failure(stop, exc.state.value)
    except BlockedAddressError as exc:
        return Failure(Stop.BLOCKED, str(exc))
    except (httpx.HTTPError, httpx.InvalidURL, OSError, ValueError) as exc:
        return Failure(Stop.ERROR, type(exc).__name__)
    text = _decode(page)
    signals = await asyncio.to_thread(parse_html, text)
    return Observation(
        public_url(url),
        url.host,
        page.status,
        page.headers,
        signals,
        text[:_SNIPPET],
        page.classic_retry,
        page.protocol,
        page.cipher,
    )


class Fetcher:
    """Requests every URL once per investigation."""

    def __init__(self, client: InspectionClient, registrable: str, ports: PortCache) -> None:
        self._client = client
        self._ports = ports
        self._registrable = registrable
        self._seen: dict[str, asyncio.Task[Observation | Failure]] = {}

    async def follow(self, start: str, budget: list[int]) -> Chain:
        """`budget` holds the requests the host may still make."""
        chain = Chain()
        url = httpx.URL(start)
        visited: set[str] = set()
        while True:
            key = str(url)
            visited.add(key)
            task = self._seen.get(key)
            if task is None:
                if budget[0] <= 0:
                    chain.stop = Stop.BUDGET
                    return chain
                budget[0] -= 1
                observe = _observe(self._client, url, self._ports)
                task = self._seen[key] = asyncio.create_task(observe)
            # Another host may be waiting for the same response.
            answer = await asyncio.shield(task)
            if isinstance(answer, Failure):
                chain.stop, chain.error = answer.kind, answer.detail
                return chain
            chain.responses.append(answer)
            location = answer.headers.get("location")
            if answer.status not in _REDIRECT_STATUS or not location:
                return chain
            try:
                url = url.join(location.strip()).copy_with(
                    username=None, password=None, fragment=None
                )
                in_scope = self._in_scope(url)
                shown = public_url(url)
            except (httpx.InvalidURL, ValueError):
                chain.stop, chain.error = Stop.ERROR, "invalid redirect"
                return chain
            chain.locations.append(shown)
            if not in_scope:
                chain.stop, chain.external = Stop.OUT_OF_SCOPE, shown
                return chain
            if str(url) in visited:
                chain.stop = Stop.LOOP
                return chain
            if len(chain.locations) > MAX_REDIRECTS:
                chain.stop = Stop.REDIRECT_LIMIT
                return chain

    def _in_scope(self, url: httpx.URL) -> bool:
        if url.scheme not in {"http", "https"}:
            return False
        if url.port is not None and url.port not in ALLOWED_PORTS:
            return False
        # An IP address has no registrable domain, so it is never in scope.
        return registrable_domain(url.host.rstrip(".")) == self._registrable

    def observations(self) -> tuple[Observation, ...]:
        found = []
        for url, task in sorted(self._seen.items()):
            if task.done() and not task.cancelled() and task.exception() is None:
                answer = task.result()
                if isinstance(answer, Observation) and not url.endswith(SECURITY_TXT_PATH):
                    found.append(answer)
        return tuple(found)

    def cancel(self) -> None:
        for task in self._seen.values():
            task.cancel()


@dataclass(frozen=True)
class HostReport:
    host: str
    http: Chain
    https: Chain
    security_txt: Chain | None


class HttpCollector(BaseCollector):
    name = "http"
    namespace = "web"
    tier = Tier.LIGHT
    timeout_s = 300.0
    depends_on = ("targets",)
    after = ("asn", "wildcard_probe")

    def __init__(self, budget_s: float | None = None) -> None:
        self._budget_s = self.timeout_s - 15 if budget_s is None else budget_s

    async def collect(self, ctx: InvestigationContext) -> CollectorResult:
        if ctx.inspect is None:
            return CollectorResult(skipped=True, warnings=[message("contact_unavailable")])
        hosts = contact_hosts(ctx)
        probed = probe_data(ctx)
        # The probe's fetcher remembers what was requested already.
        fetcher = probed.fetcher or Fetcher(ctx.inspect, ctx.target.registrable_domain, ctx.ports)
        reports: dict[str, HostReport] = {}

        async def work(host: Host) -> None:
            reports[host.name] = probed.reports.get(host.name) or await visit(fetcher, host.name)

        try:
            done = await for_each_host(
                ctx, hosts, work, concurrency=_CONCURRENCY, budget_s=self._budget_s
            )
            observations = fetcher.observations()
        finally:
            fetcher.cancel()

        result = CollectorResult()
        if done < len(hosts):
            result.warnings.append(message("contact_incomplete", checked=done, total=len(hosts)))
        ordered = [
            (host, host_record(reports[host.name])) for host in hosts if host.name in reports
        ]
        for host, record in ordered:
            if host.name in probed.defaults:
                record["wildcard_default"] = True
            if host.name in ctx.ports.classic_hosts:
                record["classic_retry"] = classic_retry(reports[host.name])
        result.raw = build_facts([record for _, record in ordered])
        closed = sum(record["ports_unavailable"] for _, record in ordered)
        if closed:
            result.warnings.append(message("http_ports_unavailable", count=closed))
        silent = sum(not record["reachable"] for _, record in ordered) - closed
        if silent:
            result.warnings.append(message("http_no_answer", count=silent))
        for host, record in ordered:
            result.assets.append(_asset(host, record))
        result.artifacts = {"observations": observations}
        return result


async def visit(fetcher: Fetcher, host: str) -> HostReport:
    budget = [MAX_REQUESTS_PER_HOST]
    http = await fetcher.follow(f"http://{host}/", budget)
    https = await fetcher.follow(f"https://{host}/", budget)
    security_txt = None
    # Without any HTTPS answer there is nothing to ask.
    if https.responses:
        security_txt = await fetcher.follow(f"https://{host}{SECURITY_TXT_PATH}", budget)
    return HostReport(host, http, https, security_txt)


def upgrades_to_https(chain: Chain) -> bool | None:
    if any(location.startswith("https://") for location in chain.locations):
        return True
    final = chain.final
    # An error page over HTTP does not show how real content would be served.
    return False if final is not None and final.status < 400 else None


def hsts_enabled(value: str) -> bool:
    match = re.search(r"max-age\s*=\s*\"?(\d+)", value, re.IGNORECASE)
    return match is not None and int(match.group(1)) > 0


def parse_cookie(header: str) -> dict[str, Any] | None:
    """Name and flags only; the value is dropped here."""
    first, *attributes = header.split(";")
    name, separator, _ = first.partition("=")
    if not separator or not name.strip():
        return None
    flags = {}
    for attribute in attributes:
        key, _, value = attribute.partition("=")
        flags[key.strip().lower()] = value.strip()
    same_site = flags.get("samesite")
    return {
        "name": name.strip()[:100],
        "secure": "secure" in flags,
        "http_only": "httponly" in flags,
        "same_site": same_site[:20] if same_site else None,
    }


def _cookies(responses: Sequence[Observation]) -> list[dict[str, Any]]:
    found: dict[str, dict[str, Any]] = {}
    for response in responses:
        for header in response.headers.get_list("set-cookie"):
            if (cookie := parse_cookie(header)) and len(found) < _MAX_COOKIES:
                found[cookie["name"]] = cookie
    return list(found.values())


def _version_headers(responses: Sequence[Observation]) -> dict[str, str]:
    found: dict[str, str] = {}
    for response in responses:
        for name in _VERSION_HEADERS:
            value = response.headers.get(name)
            if value:
                found.setdefault(name, value[:_MAX_HEADER])
    return found


def _security_txt(chain: Chain | None) -> dict[str, Any]:
    """`present` is None when the answer does not settle it."""
    final = chain.final if chain else None
    if final is None:
        return {"present": None, "status": None}
    present: bool | None = None
    if final.status == 200:
        content_type = final.headers.get("content-type", "").lower()
        has_contact = re.search(r"^contact\s*:", final.snippet, re.IGNORECASE | re.MULTILINE)
        # A "soft 404" page answers 200 too.
        present = content_type.startswith("text/plain") and has_contact is not None
    elif final.status in {404, 410}:
        present = False
    return {"present": present, "status": final.status, "url": final.url}


def _side(chain: Chain) -> dict[str, Any]:
    final = chain.final
    status = final.status if final else (chain.responses[-1].status if chain.responses else None)
    return {
        "status": status,
        "final_url": final.url if final else None,
        "redirects": chain.locations,
        "stop": chain.stop.value if chain.stop else None,
        "error": chain.error,
        "external_redirect": chain.external,
    }


def host_record(report: HostReport) -> dict[str, Any]:
    host = report.host
    own = [r for r in (*report.http.responses, *report.https.responses) if r.host == host]
    final = report.https.final or report.http.final
    # Page headers are judged only on a page this host served itself.
    page = final if final is not None and final.host == host else None
    https_first = report.https.responses[0] if report.https.responses else None
    shown = page or https_first or (report.http.responses[0] if report.http.responses else None)

    headers = (
        {
            name: value[:_MAX_HEADER] if (value := shown.headers.get(name)) else None
            for name in SECURITY_HEADERS
        }
        if shown
        else dict.fromkeys(SECURITY_HEADERS)
    )
    if https_first is not None:
        # HSTS belongs to the host's own first HTTPS answer, redirect or not.
        value = https_first.headers.get("strict-transport-security")
        headers["strict-transport-security"] = value[:_MAX_HEADER] if value else None

    return {
        "host": host,
        "reachable": bool(report.http.responses or report.https.responses),
        # Ports 80 and 443 are both closed or silent: a state of the host, not a failure.
        "ports_unavailable": all(
            chain.stop in _PORT_STOPS and not chain.responses
            for chain in (report.http, report.https)
        ),
        "http": {**_side(report.http), "upgrades_to_https": upgrades_to_https(report.http)},
        "https": _side(report.https),
        "status": final.status if final else _side(report.https)["status"],
        "url": final.url if final else None,
        "title": final.signals.title if final else None,
        "security_headers": headers,
        "cookies": _cookies(own),
        "version_headers": _version_headers(own),
        "security_txt": _security_txt(report.security_txt),
        "checks": _checks(report, page, https_first),
    }


def classic_retry(report: HostReport) -> dict[str, str | None]:
    """What the retried connection offered and agreed on; all unknown if it failed too."""
    chains = (report.https, report.http, report.security_txt)
    answered = next(
        (
            response
            for chain in chains
            if chain is not None
            for response in chain.responses
            if response.classic_retry and response.host == report.host and response.tls_cipher
        ),
        None,
    )
    return {
        "offered_group": CLASSIC_GROUP,
        "protocol": answered.tls_protocol if answered else None,
        "cipher": answered.tls_cipher if answered else None,
    }


def _checks(
    report: HostReport, page: Observation | None, https_first: Observation | None
) -> dict[str, bool | None]:
    """True: the problem is there. False: it is not. None: could not be judged."""
    checks: dict[str, bool | None] = dict.fromkeys(_CHECKS)
    upgrades = upgrades_to_https(report.http)
    checks["no_https_redirect"] = None if upgrades is None else not upgrades
    if https_first is not None and https_first.status < 500:
        value = https_first.headers.get("strict-transport-security", "")
        checks["missing_hsts"] = not hsts_enabled(value)
    # These protect a page however it was served, so a plain HTTP page is judged too.
    # HSTS (above) only means something over HTTPS.
    if page is not None and 200 <= page.status < 300:
        nosniff = page.headers.get("x-content-type-options", "").lower()
        checks["missing_nosniff"] = "nosniff" not in nosniff
        if "html" in page.headers.get("content-type", "").lower():
            policy = page.headers.get("content-security-policy", "")
            meta = page.signals.meta_csp
            checks["missing_csp"] = not (policy or meta)
            frame = page.headers.get("x-frame-options", "").strip().lower()
            # frame-ancestors is ignored in a <meta> policy.
            checks["missing_frame_protection"] = not (
                frame in {"deny", "sameorigin"} or "frame-ancestors" in policy.lower()
            )
    present = _security_txt(report.security_txt)["present"]
    checks["missing_security_txt"] = None if present is None else not present
    return checks


def build_facts(records: list[dict[str, Any]]) -> dict[str, Any]:
    checked = sum(r["reachable"] for r in records)
    facts: dict[str, Any] = {"checked": checked or None, "hosts": records}
    # A host answering like its wildcard's representative is not a finding of its own.
    judged = [r for r in records if not r.get("wildcard_default")]
    for key in _CHECKS:
        names = [{"host": r["host"]} for r in judged if r["checks"][key] is True]
        facts[key] = {"count": len(names), "names": names}

    cookies = []
    for record in judged:
        weak = [
            {
                "name": c["name"],
                "missing": [
                    flag
                    for flag, key in (("Secure", "secure"), ("HttpOnly", "http_only"))
                    if not c[key]
                ],
            }
            for c in record["cookies"]
            if not (c["secure"] and c["http_only"])
        ]
        if weak:
            cookies.append({"host": record["host"], "cookies": weak})
    facts["insecure_cookies"] = {"count": len(cookies), "names": cookies}

    leaks = []
    for record in judged:
        exposed = {k: v for k, v in record["version_headers"].items() if _VERSION.search(v)}
        if exposed:
            leaks.append({"host": record["host"], "headers": exposed})
    facts["version_leak"] = {"count": len(leaks), "names": leaks}

    # Evidence says when a host was only reached by the retry.
    retried = {r["host"]: r["classic_retry"] for r in judged if r.get("classic_retry")}
    for key in (*_CHECKS, "insecure_cookies", "version_leak"):
        for entry in facts[key]["names"]:
            if entry["host"] in retried:
                entry["classic_key_exchange_retry"] = retried[entry["host"]]
    return facts


def _asset(host: Host, record: dict[str, Any]) -> AssetIn:
    keys = ("reachable", "ports_unavailable", "status", "url", "title")
    summary = {key: record[key] for key in keys}
    return AssetIn(type=host.asset_type, value=host.name, attributes={"http": summary})
