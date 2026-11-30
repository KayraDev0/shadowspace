import asyncio
import hashlib
import time
from abc import ABC, abstractmethod
from collections.abc import Awaitable, Callable
from contextlib import AbstractContextManager, nullcontext, suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, ClassVar, Self

import structlog
from pydantic import BaseModel, Field, model_validator

from app.collectors.hostname_cleanup import find_residue
from app.collectors.name_noise import Noise, NoiseReason
from app.core.dns import DnsClient
from app.core.gate import AddressGate
from app.core.http import HttpClient, InspectionClient
from app.core.messages import message
from app.core.netguard import Resolve
from app.core.ports import PortCache
from app.core.tier2 import NameserverLocator, Tier2Limits, Tier2Session
from app.core.tiers import (
    TierNotAllowedError,
    active_scope,
    ensure_collector_allowed,
    passive_scope,
)
from app.core.validation import DomainTarget
from app.core.whois import WhoisClient
from app.models.enums import AssetType, RelationType
from app.services.cache import NullCache, SubdomainCache

log = structlog.get_logger()

# Must stay well below the btree index row limit of the unique constraint on assets.
MAX_ASSET_VALUE = 1000
_HOSTNAME_TYPES = {AssetType.DOMAIN, AssetType.SUBDOMAIN, AssetType.MX, AssetType.NS}


def normalize_hostname(value: str) -> str:
    return value.strip().lower().rstrip(".").removeprefix("*.")


class AssetRef(BaseModel):
    model_config = {"frozen": True}

    type: AssetType
    value: str

    @model_validator(mode="after")
    def _normalize(self) -> Self:
        value = self.value.replace("\x00", "")
        if self.type in _HOSTNAME_TYPES:
            value = normalize_hostname(value)
        elif self.type is AssetType.IP:
            value = value.strip().lower()
        if len(value) > MAX_ASSET_VALUE:
            digest = hashlib.sha256(value.encode()).hexdigest()[:16]
            value = f"{value[: MAX_ASSET_VALUE - 20]}…#{digest}"
        if not value:
            raise ValueError("asset value is empty")
        object.__setattr__(self, "value", value)
        return self


class AssetIn(AssetRef):
    attributes: dict[str, Any] = Field(default_factory=dict)

    @property
    def ref(self) -> AssetRef:
        return AssetRef(type=self.type, value=self.value)


class RelationIn(BaseModel):
    source: AssetRef
    target: AssetRef
    type: RelationType


class CollectorResult(BaseModel):
    assets: list[AssetIn] = Field(default_factory=list)
    relations: list[RelationIn] = Field(default_factory=list)
    raw: dict[str, Any] = Field(default_factory=dict)
    # Messages built with `core.messages.message`.
    errors: list[str] = Field(default_factory=list)
    # Worth showing, but not a failure (e.g. a source's free quota is used up).
    warnings: list[str] = Field(default_factory=list)
    # The collector does not apply here (e.g. an optional tool is not installed).
    skipped: bool = False
    # In-memory data for dependent collectors only; never stored.
    artifacts: dict[str, Any] = Field(default_factory=dict, exclude=True, repr=False)

    def link(self, asset: AssetIn, parent: AssetRef, relation: RelationType) -> None:
        """Add `asset` with the edge asset -> parent (`ns_of`, `mx_of`, `txt_of`)."""
        self.assets.append(asset)
        self.relations.append(RelationIn(source=asset.ref, target=parent, type=relation))

    def add_child(self, parent: AssetRef, asset: AssetIn, relation: RelationType) -> None:
        """Add `asset` with the edge parent -> asset (`resolves_to`, `has_subdomain`)."""
        self.assets.append(asset)
        self.relations.append(RelationIn(source=parent, target=asset.ref, type=relation))


class Discoveries:
    """Subdomains reported by the sources of one investigation: name -> source names."""

    def __init__(self) -> None:
        self._sources: dict[str, set[str]] = {}
        # Distinct archived URLs per name, for the names the web archive reported.
        self.archived_urls: dict[str, int] = {}
        # Names dropped as noise: they must not be saved as assets.
        self.discarded: dict[str, Noise] = {}
        # Cut by SUBDOMAIN_MAX before verification: they must not be saved either.
        self.over_limit: frozenset[str] = frozenset()
        # Look like encoding leftovers, but have no name they could be a copy of.
        self.encoding_suspects: frozenset[str] = frozenset()

    def add(self, name: str, source: str, archived_urls: int = 0) -> None:
        self._sources.setdefault(name, set()).add(source)
        if archived_urls:
            self.archived_urls[name] = max(archived_urls, self.archived_urls.get(name, 0))

    def clean_residue(self) -> None:
        """Drop encoding leftovers. Call once every source has reported."""
        found = find_residue(self._sources)
        for name, original in found.removed.items():
            del self._sources[name]
            self.discarded[name] = Noise(NoiseReason.ENCODING_LEFTOVER, original)
        self.encoding_suspects = found.suspicious

    def snapshot(self) -> dict[str, list[str]]:
        return {name: sorted(self._sources[name]) for name in sorted(self._sources)}

    def __len__(self) -> int:
        return len(self._sources)


# Live counters of a running collector, plus the finished fraction of its work (0..1).
ProgressReporter = Callable[[dict[str, int], float], Awaitable[None]]


async def _ignore_progress(stats: dict[str, int], fraction: float) -> None:
    return None


@dataclass(frozen=True)
class InvestigationContext:
    target: DomainTarget
    http: HttpClient
    dns: DnsClient
    whois: WhoisClient
    allowed_tier: int = 1
    # Set by the runner only after the TXT record passed its re-check for this scan.
    tier2: Tier2Session | None = None
    # Why Tier 2 was requested but not allowed to run (message code).
    tier2_denied: str | None = None
    # Finds authoritative nameservers (ownership re-check, AXFR); None: none may be asked.
    nameservers: NameserverLocator | None = None
    tier2_limits: Tier2Limits = field(default_factory=Tier2Limits)
    # TIER2_REQUIRE_VERIFICATION; safe default for contexts built outside the app.
    tier2_require_verification: bool = True
    tier2_wordlist: str | None = None
    # Set when the user asked to stop the scan.
    stop: asyncio.Event = field(default_factory=asyncio.Event)
    now: datetime = field(default_factory=lambda: datetime.now(UTC))
    cache: SubdomainCache = field(default_factory=NullCache)
    discoveries: Discoveries = field(default_factory=Discoveries)
    # Results of the collectors that finished successfully, by name. A collector may only
    # read the entries of collectors it declares in `depends_on` or `after`.
    results: dict[str, "CollectorResult"] = field(default_factory=dict)
    report: ProgressReporter = _ignore_progress
    subdomain_max: int = 10_000
    # Looks at the investigated site itself; None where nothing may be contacted.
    inspect: InspectionClient | None = None
    gate: AddressGate = field(default_factory=AddressGate)
    # Target ports that could not be connected to in this investigation.
    ports: PortCache = field(default_factory=PortCache)
    # Resolves a host right before connecting to it; None where nothing may be contacted.
    target_resolve: Resolve | None = None
    host_limit: int = 100

    def root_asset(self, result: CollectorResult) -> AssetRef:
        """Add the investigated domain (and its registrable parent) to `result`."""
        root = AssetIn(type=AssetType.DOMAIN, value=self.target.fqdn)
        result.assets.append(root)
        if self.target.registrable_domain != self.target.fqdn:
            parent = AssetIn(type=AssetType.DOMAIN, value=self.target.registrable_domain)
            result.assets.append(parent)
            result.relations.append(
                RelationIn(source=parent.ref, target=root.ref, type=RelationType.HAS_SUBDOMAIN)
            )
        return root.ref


class BaseCollector(ABC):
    name: ClassVar[str]
    tier: ClassVar[int]
    timeout_s: ClassVar[float] = 15.0
    # Prefix under which `CollectorResult.raw` is visible to risk rules.
    namespace: ClassVar[str]
    # Grade category whose data this collector provides; defaults to the namespace.
    category: ClassVar[str | None] = None
    # See `collectors/dag.py`: `depends_on` must succeed, `after` only orders.
    depends_on: ClassVar[tuple[str, ...]] = ()
    after: ClassVar[tuple[str, ...]] = ()
    # Subdomain sources feed `ctx.discoveries`; consumers start after all of them finished.
    provides_discoveries: ClassVar[bool] = False
    consumes_discoveries: ClassVar[bool] = False
    # Raise when what `raw` holds or how it is derived changes: two scans are only judged
    # alike by the diff when their collectors had the same version. Kept with each scan.
    facts_version: ClassVar[int] = 1
    # Notices `ctx.stop` itself and returns what it has; others are cancelled on a stop.
    handles_stop: ClassVar[bool] = False

    @property
    def grade_category(self) -> str:
        return self.category or self.namespace

    @abstractmethod
    async def collect(self, ctx: InvestigationContext) -> CollectorResult: ...


class RunStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    DONE = "done"
    ERROR = "error"
    SKIPPED = "skipped"


@dataclass(frozen=True)
class CollectorRun:
    name: str
    status: RunStatus
    result: CollectorResult
    duration_ms: int


class _StoppedError(Exception):
    pass


async def _until_stopped(collector: BaseCollector, ctx: InvestigationContext) -> CollectorResult:
    if collector.handles_stop:
        return await collector.collect(ctx)
    work = asyncio.ensure_future(collector.collect(ctx))
    stopped = asyncio.ensure_future(ctx.stop.wait())
    try:
        await asyncio.wait({work, stopped}, return_when=asyncio.FIRST_COMPLETED)
    except BaseException:  # timeout or shutdown: take the collector down with us
        stopped.cancel()
        await _cancel(work)
        raise
    stopped.cancel()
    if work.done():
        return work.result()
    await _cancel(work)
    raise _StoppedError


async def _cancel(task: "asyncio.Future[CollectorResult]") -> None:
    task.cancel()
    with suppress(asyncio.CancelledError, Exception):
        await task


def _scope(collector: BaseCollector, ctx: InvestigationContext) -> AbstractContextManager[None]:
    if collector.tier == 0:
        return passive_scope(ctx.target.registrable_domain)
    if collector.tier >= 2 and ctx.tier2 is not None:
        return active_scope(ctx.tier2.grant)
    return nullcontext()


async def run_collector(collector: BaseCollector, ctx: InvestigationContext) -> CollectorRun:
    """Run one collector with tier check, timeout, stop request and error isolation."""
    if ctx.stop.is_set():
        stopped = CollectorResult(skipped=True, warnings=[message("stopped_by_user")])
        return CollectorRun(collector.name, RunStatus.SKIPPED, stopped, 0)
    if collector.tier >= 2 and ctx.tier2 is None and ctx.tier2_denied:
        denied = CollectorResult(skipped=True, warnings=[message(ctx.tier2_denied)])
        return CollectorRun(collector.name, RunStatus.SKIPPED, denied, 0)
    try:
        ensure_collector_allowed(
            collector.tier,
            allowed_tier=ctx.allowed_tier,
            grant=ctx.tier2.grant if ctx.tier2 is not None else None,
            target=ctx.target.fqdn,
            now=datetime.now(UTC),
        )
    except TierNotAllowedError as exc:
        denied = CollectorResult(errors=[message("tier_not_allowed", reason=exc)])
        return CollectorRun(collector.name, RunStatus.SKIPPED, denied, 0)

    started = time.perf_counter()
    status = RunStatus.DONE
    try:
        with _scope(collector, ctx):
            async with asyncio.timeout(collector.timeout_s):
                result = await _until_stopped(collector, ctx)
    except _StoppedError:
        status = RunStatus.SKIPPED
        result = CollectorResult(skipped=True, warnings=[message("stopped_by_user")])
    except TimeoutError:
        status = RunStatus.ERROR
        result = CollectorResult(errors=[message("timeout", seconds=f"{collector.timeout_s:g}")])
    except Exception as exc:  # one failing collector must not stop the investigation
        log.exception("collector_failed", collector=collector.name)
        status = RunStatus.ERROR
        result = CollectorResult(errors=[message("unexpected_error", type=type(exc).__name__)])
    if result.skipped and status is RunStatus.DONE:
        status = RunStatus.SKIPPED
    duration_ms = round((time.perf_counter() - started) * 1000)
    return CollectorRun(collector.name, status, result, duration_ms)
