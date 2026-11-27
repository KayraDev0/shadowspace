"""What Shodan InternetDB already knows about the target's addresses. Tier 0.

No port of the target is touched: the data was gathered by Shodan, is updated about
weekly and may be stale. The free API is for non-commercial use (see README).
"""

import asyncio
import ipaddress
import json
import re
from collections.abc import Awaitable, Callable, Sequence
from enum import StrEnum
from typing import Any

import httpx

from app.collectors.base import AssetIn, BaseCollector, CollectorResult, InvestigationContext
from app.collectors.targets_collector import known_addresses, listed_names
from app.core.http import ResponseTooLargeError
from app.core.messages import message
from app.core.netguard import BlockedAddressError
from app.core.ports import was_reset
from app.core.tiers import Tier
from app.models.enums import AssetType

API_URL = "https://internetdb.shodan.io/"
# Bump the version when what is kept from an answer changes.
CACHE_SOURCE = "internetdb.v2"
# Shodan's tag for software its vendor no longer supports.
EOL_TAG = "eol-product"
# Database and remote access services that should rarely face the internet.
RISKY_PORTS: dict[int, str] = {
    23: "Telnet",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    9200: "Elasticsearch",
    27017: "MongoDB",
}
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_CONCURRENCY = 5
_MAX_CVES = 1000
_MAX_LIST = 100
_MAX_TEXT = 253
# Waits before each further attempt after a reset connection.
_RETRY_DELAYS_S = (1.0, 2.0)


class Lookup(StrEnum):
    """What came of asking about one address."""

    OK = "ok"
    # InternetDB answered that it has nothing on the address.
    NO_RECORD = "no_record"
    # No usable answer, so nothing is known about the address.
    FAILED = "failed"


class FailureReason(StrEnum):
    # The connection failed: reset, timed out or blocked on the way.
    UNREACHABLE = "unreachable"
    BAD_RESPONSE = "bad_response"
    RATE_LIMITED = "rate_limited"
    # The time budget ran out before the address was asked about.
    NOT_ASKED = "not_asked"


class RateLimitedError(Exception):
    pass


class BadResponseError(Exception):
    pass


def parse_host(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict) or not isinstance(payload.get("ports"), list):
        raise BadResponseError

    def texts(key: str) -> list[str]:
        values = payload.get(key)
        items = values if isinstance(values, list) else []
        return [v[:_MAX_TEXT] for v in items if isinstance(v, str)]

    ports = sorted(
        {p for p in payload["ports"] if type(p) is int and 0 < p < 65536},
    )
    cves = sorted({v for v in texts("vulns") if _CVE.match(v)})
    return {
        "found": True,
        "ports": ports[:_MAX_LIST],
        "hostnames": texts("hostnames")[:_MAX_LIST],
        "tags": texts("tags")[:_MAX_LIST],
        "cpes": texts("cpes")[:_MAX_LIST],
        "cves": cves[:_MAX_CVES],
        "cve_count": len(cves),
    }


_NO_DATA: dict[str, Any] = {"found": False}


def _says_no_record(response: httpx.Response) -> bool:
    """InternetDB's own "No information available", not any 404 a proxy might send."""
    try:
        payload = response.json()
    except ValueError:
        return False
    return isinstance(payload, dict) and isinstance(payload.get("detail"), str)


async def _request(
    ctx: InvestigationContext, address: str, sleep: Callable[[float], Awaitable[None]]
) -> httpx.Response:
    """Retried with growing waits, but only after a reset or cut connection."""
    delays = list(_RETRY_DELAYS_S)
    while True:
        try:
            return await ctx.http.get(f"{API_URL}{address}", follow_redirects=False)
        except (httpx.TransportError, OSError) as exc:
            if not (delays and was_reset(exc)):
                raise
        await sleep(delays.pop(0))


async def _lookup(
    ctx: InvestigationContext, address: str, sleep: Callable[[float], Awaitable[None]]
) -> dict[str, Any]:
    cached = await ctx.cache.get(CACHE_SOURCE, address)
    if cached:
        try:
            stored = json.loads(cached[0])
            return dict(_NO_DATA) if stored.get("found") is False else stored
        except (ValueError, AttributeError):
            pass
    response = await _request(ctx, address, sleep)
    if response.status_code == 429:
        raise RateLimitedError
    if response.status_code == 404 and _says_no_record(response):
        data = dict(_NO_DATA)
    elif response.status_code == 200:
        try:
            data = parse_host(response.json())
        except ValueError as exc:
            raise BadResponseError from exc
    else:
        raise BadResponseError
    await ctx.cache.set(CACHE_SOURCE, address, [json.dumps(data)])
    return data


class InternetDbCollector(BaseCollector):
    name = "internetdb"
    namespace = "internetdb"
    category = "exposure"
    tier = Tier.PASSIVE
    timeout_s = 120.0
    depends_on = ("targets",)

    def __init__(
        self,
        budget_s: float | None = None,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self._budget_s = self.timeout_s - 15 if budget_s is None else budget_s
        self._sleep = sleep

    async def collect(self, ctx: InvestigationContext) -> CollectorResult:
        known = known_addresses(ctx)
        # InternetDB covers IPv4 only. Each address is asked about once.
        addresses = [a for a in known if ipaddress.ip_address(a).version == 4]
        answers: dict[str, dict[str, Any]] = {}
        failed: dict[str, FailureReason] = {}
        limited = False
        pending = iter(addresses)

        async def worker() -> None:
            nonlocal limited
            for address in pending:
                if limited:
                    failed[address] = FailureReason.RATE_LIMITED
                    continue
                try:
                    answers[address] = await _lookup(ctx, address, self._sleep)
                except RateLimitedError:
                    limited = True
                    failed[address] = FailureReason.RATE_LIMITED
                except (BadResponseError, ResponseTooLargeError):
                    failed[address] = FailureReason.BAD_RESPONSE
                except (httpx.HTTPError, BlockedAddressError, OSError):
                    failed[address] = FailureReason.UNREACHABLE

        result = CollectorResult()
        try:
            async with asyncio.timeout(self._budget_s) as budget, asyncio.TaskGroup() as group:
                for _ in range(min(_CONCURRENCY, len(addresses))):
                    group.create_task(worker())
        except TimeoutError:
            if not budget.expired():
                raise
        if limited:
            result.warnings.append(message("rate_limited"))
        reasons = list(failed.values())
        for reason, code in (
            (FailureReason.UNREACHABLE, "internetdb_unreachable"),
            (FailureReason.BAD_RESPONSE, "internetdb_failures"),
        ):
            if count := reasons.count(reason):
                # An error only when not a single address got an answer.
                target = result.errors if not answers else result.warnings
                target.append(message(code, count=count))
        if len(answers) + len(failed) < len(addresses):
            result.warnings.append(
                message("lookup_incomplete", checked=len(answers), total=len(addresses))
            )

        records = [
            _record(address, known[address], answers.get(address), failed.get(address))
            for address in addresses
        ]
        result.raw = build_facts(records)
        for record in records:
            if record["found"]:
                keys = ("ports", "hostnames", "tags", "cpes", "cves", "cve_count")
                attributes = {"internetdb": {key: record[key] for key in keys}}
                result.assets.append(
                    AssetIn(type=AssetType.IP, value=record["ip"], attributes=attributes)
                )
        await ctx.report({"found": sum(r["found"] for r in records)}, 1.0)
        return result


def _record(
    address: str,
    hosts: Sequence[str],
    answer: dict[str, Any] | None,
    error: FailureReason | None,
) -> dict[str, Any]:
    record = {"ip": address, **listed_names(hosts)}
    if answer is None:
        reason = error or FailureReason.NOT_ASKED
        return {**record, "found": False, "status": Lookup.FAILED.value, "error": reason.value}
    status = Lookup.OK if answer["found"] else Lookup.NO_RECORD
    return {**record, **answer, "status": status.value}


def _entry(record: dict[str, Any], **details: Any) -> dict[str, Any]:
    return {key: record[key] for key in ("ip", "hosts", "host_count")} | details


def build_facts(records: list[dict[str, Any]]) -> dict[str, Any]:
    known = [r for r in records if r["found"]]
    risky = [
        _entry(
            r,
            ports=[{"port": p, "service": RISKY_PORTS[p]} for p in r["ports"] if p in RISKY_PORTS],
        )
        for r in known
        if RISKY_PORTS.keys() & set(r["ports"])
    ]
    vulnerable = [
        _entry(
            r,
            cve_count=r["cve_count"],
            # Shodan infers these from reported versions; nothing was tested.
            basis="version_inference",
            cves=r["cves"],
        )
        for r in known
        if r["cves"]
    ]
    unsupported = [
        _entry(r, cpes=r["cpes"]) for r in known if EOL_TAG in {tag.lower() for tag in r["tags"]}
    ]
    return {
        # An address Shodan does not know says nothing about it, so it does not count.
        "checked": len(known) or None,
        "counts": {s.value: sum(r["status"] == s for r in records) for s in Lookup},
        "addresses": records,
        "risky_ports": {"count": len(risky), "names": risky},
        "cves": {"count": len(vulnerable), "names": vulnerable},
        "eol": {"count": len(unsupported), "names": unsupported},
    }
