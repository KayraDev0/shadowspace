"""Shared logic of the Tier 0 subdomain sources: fetching, normalisation and caching."""

import asyncio
import json
import re
from abc import abstractmethod
from collections import Counter
from collections.abc import Awaitable, Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, ClassVar

import httpx
import idna

from app.collectors.base import (
    AssetIn,
    AssetRef,
    BaseCollector,
    CollectorResult,
    InvestigationContext,
)
from app.collectors.name_ranking import cut_names
from app.core.http import ResponseTooLargeError
from app.core.messages import message
from app.core.netguard import BlockedAddressError
from app.core.tiers import Tier
from app.models.enums import AssetType, RelationType

# Underscores are valid in DNS names (e.g. `_sip._tcp`), unlike in the investigated domain.
_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
_MAX_NAME = 253
# A single source may return this many times SUBDOMAIN_MAX. The real limit is applied
# once all sources reported, because only then is it known which names several of them have.
_SOURCE_HEADROOM = 10


def normalize_subdomain(raw: str, registrable_domain: str) -> str | None:
    """Canonical ASCII form of a name strictly below `registrable_domain`, else None."""
    name = raw.strip().lower().rstrip(".")
    while name.startswith("*."):
        name = name[2:]
    if not name or len(name) > _MAX_NAME * 4:
        return None
    if not name.isascii():
        try:
            name = idna.uts46_remap(name, std3_rules=False).rstrip(".")
            name = ".".join(
                label if label.isascii() else idna.alabel(label).decode("ascii")
                for label in name.split(".")
            )
        except (idna.IDNAError, UnicodeError):
            return None
    if len(name) > _MAX_NAME or not name.endswith(f".{registrable_domain}"):
        return None
    if not all(_LABEL.match(label) for label in name.split(".")):
        return None
    return name


def normalize_all(raw: Iterable[str], registrable_domain: str) -> list[str]:
    names = (normalize_subdomain(item, registrable_domain) for item in raw)
    return sorted({name for name in names if name})


@dataclass
class Fetched:
    """What a source returned. Only complete, problem-free results are cached."""

    names: set[str] = field(default_factory=set)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    skipped: bool = False
    # Distinct archived URLs per normalised name, where the source can tell.
    url_counts: Counter[str] = field(default_factory=Counter)


def _encode(names: list[str], url_counts: Mapping[str, int]) -> list[str]:
    """Cache entries: `name`, or `name count`. Names never contain spaces."""
    return [f"{n} {url_counts[n]}" if url_counts.get(n) else n for n in names]


def _decode(entries: Iterable[str]) -> tuple[list[str], Counter[str]]:
    names: list[str] = []
    url_counts: Counter[str] = Counter()
    for entry in entries:
        name, _, count = entry.partition(" ")
        names.append(name)
        if count.isdecimal():
            url_counts[name] = int(count)
    return names, url_counts


class SourceError(Exception):
    """A request that produced no usable data. `message` is a translatable code."""

    def __init__(self, code: str, **params: object) -> None:
        super().__init__(message(code, **params))
        self.message = message(code, **params)
        self.rate_limited = code == "rate_limited"


class SubdomainSource(BaseCollector):
    tier = Tier.PASSIVE
    category = "subdomain"
    provides_discoveries = True
    # Delays between attempts; empty means a single attempt.
    backoff_s: ClassVar[tuple[float, ...]] = ()
    # Raise it when this source starts to extract names differently.
    cache_version: ClassVar[int] = 1

    def __init__(self, sleep: Callable[[float], Awaitable[None]] = asyncio.sleep) -> None:
        self._sleep = sleep

    @abstractmethod
    async def fetch(self, ctx: InvestigationContext, result: Fetched) -> None:
        """Add raw names to `result`; raise `SourceError` when a request fails.

        Names added before a failure are kept.
        """

    @property
    def cache_key(self) -> str:
        return self.name if self.cache_version == 1 else f"{self.name}.v{self.cache_version}"

    async def collect(self, ctx: InvestigationContext) -> CollectorResult:
        domain = ctx.target.registrable_domain
        fetched = Fetched()
        names = await ctx.cache.get(self.cache_key, domain)
        cached = names is not None
        if names is None:
            try:
                await self.fetch(ctx, fetched)
            except SourceError as exc:
                target = fetched.warnings if exc.rate_limited else fetched.errors
                target.append(exc.message)
            names = normalize_all(fetched.names, domain)
            if not (fetched.errors or fetched.warnings or fetched.skipped):
                await ctx.cache.set(self.cache_key, domain, _encode(names, fetched.url_counts))
        else:
            names, fetched.url_counts = _decode(names)
            # Never trust stored data to still be in scope.
            names = normalize_all(names, domain)

        # The investigated name is already the root asset.
        names = [name for name in names if name != ctx.target.fqdn]
        ceiling = ctx.subdomain_max * _SOURCE_HEADROOM
        if len(names) > ceiling:
            kept = cut_names(
                {name: [self.name] for name in names}, ctx.target.fqdn, domain, ceiling
            )
            fetched.warnings.append(
                message("subdomain_limit", limit=ceiling, dropped=len(names) - len(kept))
            )
            names = sorted(kept)

        result = CollectorResult(
            errors=fetched.errors, warnings=fetched.warnings, skipped=fetched.skipped
        )
        # Without it, "no names" and "no reply" would look the same.
        answered = not (fetched.errors or fetched.warnings or fetched.skipped)
        result.raw = {"found": len(names), "cached": cached, "answered": answered}
        ctx.root_asset(result)
        parent = AssetRef(type=AssetType.DOMAIN, value=domain)
        for name in names:
            attributes: dict[str, Any] = {"sources": [self.name]}
            if count := fetched.url_counts.get(name):
                attributes["archived_urls"] = count
            asset = AssetIn(type=AssetType.SUBDOMAIN, value=name, attributes=attributes)
            result.add_child(parent, asset, RelationType.HAS_SUBDOMAIN)
        return result

    async def get(
        self,
        ctx: InvestigationContext,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        timeout_s: float = 30.0,
        max_bytes: int | None = None,
        follow_redirects: bool = True,
    ) -> httpx.Response:
        """A successful response, retried with backoff on timeouts, 429 and 5xx."""
        delays = list(self.backoff_s)
        while True:
            retry = True
            try:
                response = await ctx.http.get(
                    url,
                    headers=headers,
                    timeout_s=timeout_s,
                    max_bytes=max_bytes,
                    follow_redirects=follow_redirects,
                )
            except httpx.TimeoutException:
                error = SourceError("request_timeout")
            except ResponseTooLargeError:
                error, retry = SourceError("response_too_large"), False
            except BlockedAddressError:
                error, retry = SourceError("request_failed", reason="BlockedAddressError"), False
            except httpx.HTTPError as exc:
                error = SourceError("request_failed", reason=type(exc).__name__)
            else:
                if response.status_code == 200:
                    return response
                if response.status_code == 429:
                    error = SourceError("rate_limited")
                else:
                    error = SourceError("http_status", status=response.status_code)
                    retry = response.status_code >= 500
            if not (retry and delays):
                raise error
            await self._sleep(delays.pop(0))


def parse_json(response: httpx.Response) -> Any:
    try:
        return json.loads(response.content)
    except (ValueError, RecursionError) as exc:
        raise SourceError("invalid_response") from exc
