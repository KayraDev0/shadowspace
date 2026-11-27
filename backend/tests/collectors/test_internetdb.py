import json
import ssl
from typing import Any

import httpx
import pytest
import respx

from app.analyzers.risk_engine import evaluate
from app.collectors.base import CollectorResult, CollectorRun, RunStatus, run_collector
from app.collectors.internetdb_collector import API_URL, InternetDbCollector
from app.models.enums import AssetType
from tests.conftest import ContextFactory
from tests.fakes import MemoryCache, fixture_text

IP = "93.184.215.14"
OTHER = "93.184.215.15"
V6 = "2606:4700:4700::1111"
EXPOSED = fixture_text("internetdb/exposed.json")


NO_RECORD = {"detail": "No information available"}


async def collect(
    make_context: ContextFactory,
    addresses: dict[str, tuple[str, ...]],
    waits: list[float] | None = None,
    **context: Any,
) -> CollectorRun:
    ctx = make_context(**context)
    ctx.results["targets"] = CollectorResult(artifacts={"addresses": addresses})

    async def sleep(seconds: float) -> None:
        if waits is not None:
            waits.append(seconds)

    return await run_collector(InternetDbCollector(sleep=sleep), ctx)


def statuses(run: CollectorRun) -> dict[str, tuple[str, str | None]]:
    return {r["ip"]: (r["status"], r.get("error")) for r in run.result.raw["addresses"]}


def reset(cause: type[Exception] = ConnectionResetError) -> httpx.ConnectError:
    """As httpx reports a reset during the TLS handshake: the socket error is the cause."""
    error = httpx.ConnectError("reset")
    error.__cause__ = cause()
    return error


def read_reset() -> httpx.ReadError:
    error = httpx.ReadError("reset")
    error.__cause__ = ConnectionResetError()
    return error


@respx.mock
async def test_ports_and_cves(make_context: ContextFactory) -> None:
    route = respx.get(f"{API_URL}{IP}").respond(200, text=EXPOSED)
    run = await collect(
        make_context, {IP: ("db.example.com", "www.example.com"), V6: ("www.example.com",)}
    )

    assert run.status is RunStatus.DONE
    assert (run.result.errors, run.result.warnings) == ([], [])
    # One request per address, and none for IPv6.
    assert route.call_count == 1
    assert len(respx.calls) == 1
    assert run.result.raw["checked"] == 1
    assert run.result.raw["risky_ports"]["names"] == [
        {
            "ip": IP,
            "hosts": ["db.example.com", "www.example.com"],
            "host_count": 2,
            "ports": [{"port": 3306, "service": "MySQL"}, {"port": 3389, "service": "RDP"}],
        }
    ]
    (cves,) = run.result.raw["cves"]["names"]
    assert (cves["cves"], cves["cve_count"]) == (["CVE-2020-0001", "CVE-2021-0002"], 2)
    assert cves["basis"] == "version_inference"
    assert run.result.raw["eol"]["count"] == 0
    (asset,) = run.result.assets
    assert (asset.type, asset.value) == (AssetType.IP, IP)
    assert asset.attributes["internetdb"]["ports"] == [80, 443, 3306, 3389]


@respx.mock
async def test_answers_are_cached(make_context: ContextFactory) -> None:
    found = respx.get(f"{API_URL}{IP}").respond(200, text=EXPOSED)
    unknown = respx.get(f"{API_URL}{OTHER}").respond(404, json=NO_RECORD)
    cache = MemoryCache()
    addresses = {IP: ("a.example.com",), OTHER: ("b.example.com",)}

    first = await collect(make_context, addresses, cache=cache)
    second = await collect(make_context, addresses, cache=cache)

    assert (found.call_count, unknown.call_count) == (1, 1)
    assert first.result.raw == second.result.raw


@respx.mock
async def test_unknown_address_is_not_clean(make_context: ContextFactory) -> None:
    respx.get(f"{API_URL}{IP}").respond(404, json=NO_RECORD)
    run = await collect(make_context, {IP: ("a.example.com",)})
    assert run.status is RunStatus.DONE
    assert run.result.raw["checked"] is None
    assert run.result.raw["addresses"] == [
        {
            "ip": IP,
            "hosts": ["a.example.com"],
            "host_count": 1,
            "found": False,
            "status": "no_record",
        }
    ]
    assert run.result.raw["counts"] == {"ok": 0, "no_record": 1, "failed": 0}
    assert (run.result.errors, run.result.warnings) == ([], [])
    assert run.result.assets == []
    for key in ("risky_ports", "cves", "eol"):
        assert run.result.raw[key]["count"] == 0
    assert evaluate({"internetdb": run.result.raw}) == []


@respx.mock
async def test_no_addresses(make_context: ContextFactory) -> None:
    run = await collect(make_context, {})
    assert run.status is RunStatus.DONE
    assert (run.result.raw["checked"], run.result.errors) == (None, [])


@pytest.mark.parametrize(
    ("reply", "reason"),
    [
        (httpx.Response(200, text="<html>"), "bad_response"),
        (httpx.Response(200, json=[1, 2]), "bad_response"),
        (httpx.Response(200, json={"ports": "80"}), "bad_response"),
        (httpx.Response(500), "bad_response"),
        # A 404 that is not InternetDB's own answer, e.g. a proxy's block page.
        (httpx.Response(404, text="<html>blocked</html>"), "bad_response"),
        (httpx.Response(302, headers={"Location": "https://elsewhere.test/"}), "bad_response"),
        (httpx.ReadTimeout("slow"), "unreachable"),
        (httpx.ConnectError("refused"), "unreachable"),
    ],
)
async def test_failed_lookups_are_not_missing_records(
    reply: httpx.Response | Exception, reason: str, make_context: ContextFactory
) -> None:
    cache = MemoryCache()
    waits: list[float] = []
    with respx.mock:
        route = respx.get(f"{API_URL}{IP}")
        if isinstance(reply, Exception):
            route.mock(side_effect=reply)
        else:
            route.mock(return_value=reply)
        run = await collect(make_context, {IP: ("a.example.com",)}, waits, cache=cache)
    code = "internetdb_unreachable" if reason == "unreachable" else "internetdb_failures"
    assert run.result.errors == [f"{code}|count=1"]
    assert statuses(run) == {IP: ("failed", reason)}
    assert run.result.raw["checked"] is None
    assert cache.data == {}
    # Only a reset is worth asking again.
    assert (route.call_count, waits) == (1, [])


async def collect_flaky(
    make_context: ContextFactory, *replies: httpx.Response | Exception
) -> tuple[CollectorRun, int, list[float]]:
    """The client is replaced because respx overwrites the cause of what it raises."""
    ctx = make_context()
    ctx.results["targets"] = CollectorResult(artifacts={"addresses": {IP: ("a.example.com",)}})
    remaining = list(replies)
    waits: list[float] = []
    calls = 0

    async def get(url: str, **_: Any) -> httpx.Response:
        nonlocal calls
        calls += 1
        reply = remaining.pop(0) if len(remaining) > 1 else remaining[0]
        if isinstance(reply, Exception):
            raise reply
        return reply

    async def sleep(seconds: float) -> None:
        waits.append(seconds)

    ctx.http.get = get  # type: ignore[method-assign]
    run = await run_collector(InternetDbCollector(sleep=sleep), ctx)
    return run, calls, waits


@pytest.mark.parametrize(
    "error",
    [
        reset(),
        reset(ssl.SSLEOFError),
        read_reset(),
        httpx.RemoteProtocolError("cut off"),
    ],
)
async def test_a_reset_connection_is_retried_twice_with_growing_waits(
    error: httpx.TransportError, make_context: ContextFactory
) -> None:
    run, calls, waits = await collect_flaky(make_context, error)
    assert (calls, waits) == (3, [1.0, 2.0])
    assert statuses(run) == {IP: ("failed", "unreachable")}


async def test_a_retry_that_works_is_a_normal_answer(make_context: ContextFactory) -> None:
    answer = httpx.Response(200, text=EXPOSED)
    run, calls, waits = await collect_flaky(make_context, reset(), answer)
    assert (calls, waits) == (2, [1.0])
    assert statuses(run) == {IP: ("ok", None)}
    assert (run.result.errors, run.result.warnings) == ([], [])


@respx.mock
async def test_one_unreachable_address_is_only_a_warning(make_context: ContextFactory) -> None:
    respx.get(f"{API_URL}{IP}").respond(404, json=NO_RECORD)
    respx.get(f"{API_URL}{OTHER}").mock(side_effect=httpx.ConnectTimeout("slow"))
    run = await collect(make_context, {IP: ("a.example.com",), OTHER: ("b.example.com",)})
    assert (run.result.errors, run.result.warnings) == ([], ["internetdb_unreachable|count=1"])
    assert statuses(run) == {IP: ("no_record", None), OTHER: ("failed", "unreachable")}


@respx.mock
async def test_rate_limit_stops_asking(make_context: ContextFactory) -> None:
    route = respx.get(url__startswith=API_URL).respond(429)
    addresses = {f"93.184.216.{n}": ("a.example.com",) for n in range(40)}
    run = await collect(make_context, addresses)
    assert run.result.warnings == ["rate_limited"]
    assert route.call_count <= 5
    # Those never asked about are listed too, not dropped.
    assert set(statuses(run).values()) == {("failed", "rate_limited")}
    assert len(statuses(run)) == 40


@respx.mock
async def test_odd_values_are_dropped(make_context: ContextFactory) -> None:
    payload = {"ports": [22, "x", True, -1, 70000], "vulns": [None, "CVE-1"], "tags": "no"}
    respx.get(f"{API_URL}{IP}").respond(200, text=json.dumps(payload))
    run = await collect(make_context, {IP: ("a.example.com",)})
    (record,) = run.result.raw["addresses"]
    assert (record["ports"], record["cves"], record["tags"]) == ([22], [], [])


@respx.mock
async def test_web_only_addresses_with_end_of_life_software(make_context: ContextFactory) -> None:
    """Shaped like real answers: only port 80, old versions, many CVEs, one eol tag."""
    cves = [f"CVE-2019-{n:04d}" for n in range(1, 171)]
    respx.get(f"{API_URL}{IP}").respond(
        200,
        json={
            "ip": IP,
            "ports": [80],
            "tags": ["eol-product"],
            "cpes": ["cpe:/a:php:php:7.1.26", "cpe:/o:debian:debian_linux"],
            "hostnames": [],
            "vulns": cves,
        },
    )
    respx.get(f"{API_URL}{OTHER}").respond(404, json={"detail": "No information available"})
    names = tuple(f"n{i}.example.com" for i in range(45))

    run = await collect(make_context, {IP: names, OTHER: ("silent.example.com",)})

    matches = {m.rule.id: m for m in evaluate({"internetdb": run.result.raw})}
    # No database or remote access port, so no high finding.
    assert set(matches) == {"EXPOSURE-002", "EXPOSURE-004"}
    (listed,) = matches["EXPOSURE-002"].evidence["internetdb.cves.names"]
    assert (listed["ip"], listed["cve_count"], len(listed["cves"])) == (IP, 170, 170)
    # A shared address lists a few names and says how many there are.
    assert (len(listed["hosts"]), listed["host_count"]) == (20, 45)
    (eol,) = matches["EXPOSURE-004"].evidence["internetdb.eol.names"]
    assert eol["cpes"] == ["cpe:/a:php:php:7.1.26", "cpe:/o:debian:debian_linux"]
    # The address Shodan knows nothing about appears in no finding.
    assert OTHER not in str([m.evidence for m in matches.values()])
