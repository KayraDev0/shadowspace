"""Domain registration data via RDAP, falling back to WHOIS. Tier 0."""

import asyncio
import json
import time
from typing import Any
from urllib.parse import urlsplit

import httpx

from app.collectors.base import AssetIn, BaseCollector, CollectorResult, InvestigationContext
from app.collectors.registration import (
    Registration,
    is_whois_not_found,
    parse_rdap,
    parse_whois,
)
from app.core.messages import message
from app.core.netguard import BlockedAddressError
from app.core.tiers import PassiveViolationError
from app.core.whois import WhoisError
from app.models.enums import AssetType, RelationType

BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
_BOOTSTRAP_TTL_S = 24 * 3600
_RDAP_BUDGET_S = 8.0
_MAX_STORED_WHOIS = 20_000
_FETCH_ERRORS = (
    httpx.HTTPError,
    BlockedAddressError,
    PassiveViolationError,
    ValueError,
    TimeoutError,
)


class RdapError(Exception):
    pass


class RdapBootstrap:
    """IANA TLD -> RDAP base URL registry, cached in memory."""

    def __init__(self) -> None:
        self._services: dict[str, str] = {}
        self._fetched_at: float | None = None
        self._lock = asyncio.Lock()

    async def base_url(self, ctx: InvestigationContext, domain: str) -> str | None:
        async with self._lock:
            now = time.monotonic()
            if self._fetched_at is None or now - self._fetched_at > _BOOTSTRAP_TTL_S:
                response = await ctx.http.get(BOOTSTRAP_URL)
                response.raise_for_status()
                self._services = _parse_bootstrap(response.json())
                self._fetched_at = now
        labels = domain.split(".")
        for start in range(1, len(labels)):
            if url := self._services.get(".".join(labels[start:])):
                return url
        return None


def _parse_bootstrap(data: Any) -> dict[str, str]:
    services: dict[str, str] = {}
    try:
        for tlds, urls in data["services"]:
            https = [url for url in urls if urlsplit(url).scheme == "https"]
            if https:
                services.update({tld.lower(): https[0] for tld in tlds})
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError("malformed RDAP bootstrap file") from exc
    return services


class RdapCollector(BaseCollector):
    name = "rdap"
    namespace = "domain"
    tier = 0
    timeout_s = 20.0

    def __init__(self) -> None:
        self._bootstrap = RdapBootstrap()

    async def collect(self, ctx: InvestigationContext) -> CollectorResult:
        result = CollectorResult()
        ctx.root_asset(result)
        domain = ctx.target.registrable_domain

        record: Registration | None = None
        found: bool | None = None
        source: str | None = None
        response_data: Any = None

        try:
            async with asyncio.timeout(_RDAP_BUDGET_S):
                response_data = await self._fetch_rdap(ctx, domain)
            if response_data is not None:
                record, source, found = parse_rdap(response_data), "rdap", True
        except (RdapError, *_FETCH_ERRORS) as exc:
            result.errors.append(_rdap_error(exc))

        if record is None:
            try:
                whois = await ctx.whois.lookup(domain)
                response_data = {"server": whois.server, "text": whois.text[:_MAX_STORED_WHOIS]}
                if is_whois_not_found(whois.text):
                    source, found = "whois", False
                else:
                    parsed = parse_whois(whois.text)
                    if parsed == Registration():
                        result.errors.append(message("whois_unparsed"))
                    else:
                        record, source, found = parsed, "whois", True
            except (WhoisError, BlockedAddressError, PassiveViolationError, ConnectionError) as exc:
                result.errors.append(message("whois_failed", reason=exc))

        facts = (record or Registration()).to_facts(ctx.now)
        result.raw = {
            "registrable_domain": domain,
            "source": source,
            "found": found,
            **facts,
            "response": response_data,
        }
        if record is not None:
            registrable = AssetIn(
                type=AssetType.DOMAIN,
                value=domain,
                attributes={
                    key: facts[key]
                    for key in ("registrar", "created_at", "expires_at", "statuses")
                    if facts[key]
                },
            )
            result.assets.append(registrable)
            for host in record.nameservers:
                try:
                    nameserver = AssetIn(type=AssetType.NS, value=host)
                except ValueError:
                    continue
                result.link(nameserver, registrable.ref, RelationType.NS_OF)
        return result

    async def _fetch_rdap(self, ctx: InvestigationContext, domain: str) -> dict[str, Any] | None:
        base = await self._bootstrap.base_url(ctx, domain)
        if base is None:
            return None  # The TLD has no RDAP service; WHOIS is the only option.
        url = f"{base.rstrip('/')}/domain/{domain}"
        response = await ctx.http.get(url, headers={"Accept": "application/rdap+json"})
        if response.status_code != 200:
            raise RdapError(f"server answered HTTP {response.status_code}")
        data = json.loads(response.content)
        if not isinstance(data, dict) or data.get("objectClassName") != "domain":
            raise RdapError("response is not an RDAP domain object")
        return data


def _rdap_error(exc: Exception) -> str:
    if isinstance(exc, RdapError):
        return message("rdap_failed", reason=exc)
    return message("rdap_failed", reason=type(exc).__name__)
