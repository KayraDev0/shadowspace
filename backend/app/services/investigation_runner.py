"""Runs the collectors of one investigation and persists the results.

Executed by the ARQ worker (`app/worker.py`).
"""

import asyncio
import copy
import uuid
from collections.abc import Sequence
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any

import structlog
from sqlalchemy import update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.analyzers.https_offer import with_https_offer
from app.analyzers.risk_engine import AFFECTED_KEY, Match, evaluate
from app.collectors.base import (
    AssetRef,
    BaseCollector,
    CollectorRun,
    InvestigationContext,
    ProgressReporter,
    RunStatus,
    run_collector,
)
from app.collectors.dag import build_graph, run_dag
from app.core.validation import DomainTarget, validate_domain
from app.models import Asset, Finding, Investigation, RawEvidence, Relation
from app.models.enums import AssetType, InvestigationStatus
from app.services.context import ContextFactory

log = structlog.get_logger()

AssetKey = tuple[str, str]
# Collection ends here; the rest is analysis and persistence.
_COLLECTION_PROGRESS = 90
_BATCH_SIZE = 1000
# Upper bound for a whole investigation.
RUN_TIMEOUT_S = 15 * 60


def sanitize(value: Any) -> Any:
    """Postgres rejects NUL and lone surrogates in text and JSONB; DNS data may contain them."""
    if isinstance(value, str):
        return value.replace("\x00", "").encode("utf-8", "replace").decode("utf-8")
    if isinstance(value, dict):
        return {sanitize(str(key)): sanitize(item) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [sanitize(item) for item in value]
    return value


def initial_collector_status(collectors: Sequence[BaseCollector]) -> dict[str, Any]:
    return {c.name: _status_entry(c, RunStatus.PENDING) for c in collectors}


def _status_entry(
    collector: BaseCollector,
    status: RunStatus,
    *,
    duration_ms: int | None = None,
    errors: list[str] | None = None,
    warnings: list[str] | None = None,
    stats: dict[str, int] | None = None,
) -> dict[str, Any]:
    return {
        "status": status.value,
        "tier": collector.tier,
        "facts_version": collector.facts_version,
        "duration_ms": duration_ms,
        "errors": errors or [],
        "warnings": warnings or [],
        "stats": stats or {},
    }


class _ProgressTracker:
    """Writes collector states, counters and the percentage to the investigation row."""

    def __init__(self, runner: "InvestigationRunner", investigation_id: uuid.UUID) -> None:
        self._runner = runner
        self._id = investigation_id
        self._collectors = runner.collectors
        self._states = initial_collector_status(self._collectors)
        # Finished share of each collector, 0..1.
        self._done = {c.name: 0.0 for c in self._collectors}
        # Serialises writes so a slower one cannot overwrite a newer one.
        self._lock = asyncio.Lock()

    async def save(self) -> None:
        async with self._lock:
            await self._write()

    async def started(self, collector: BaseCollector) -> None:
        async with self._lock:
            stats = self._states[collector.name]["stats"]
            self._states[collector.name] = _status_entry(collector, RunStatus.RUNNING, stats=stats)
            await self._write()

    def reporter(self, collector: BaseCollector) -> ProgressReporter:
        async def report(stats: dict[str, int], fraction: float) -> None:
            async with self._lock:
                self._states[collector.name]["stats"].update(stats)
                self._done[collector.name] = min(max(fraction, 0.0), 1.0)
                await self._write()

        return report

    async def finished(
        self,
        collector: BaseCollector,
        run: CollectorRun,
        stats: dict[str, int],
        discovered: int,
    ) -> None:
        async with self._lock:
            self._done[collector.name] = 1.0
            self._states[collector.name] = _status_entry(
                collector,
                run.status,
                duration_ms=run.duration_ms,
                errors=sanitize(run.result.errors),
                warnings=sanitize(run.result.warnings),
                stats={**self._states[collector.name]["stats"], **stats},
            )
            if collector.provides_discoveries:
                # The consumers show the running total of unique names.
                for consumer in self._collectors:
                    if consumer.consumes_discoveries:
                        self._states[consumer.name]["stats"]["found"] = discovered
            await self._write()

    async def _write(self) -> None:
        total = max(len(self._done), 1)
        await self._runner._update(
            self._id,
            collector_status=copy.deepcopy(self._states),
            progress=int(sum(self._done.values()) * _COLLECTION_PROGRESS / total),
        )


class InvestigationRunner:
    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        collectors: Sequence[BaseCollector],
        context_factory: ContextFactory,
        concurrency: int = 8,
    ) -> None:
        self.sessions = sessions
        self.collectors = list(collectors)
        # Fail at start-up, not during the first investigation.
        build_graph(self.collectors)
        self._context_factory = context_factory
        # Shared by every investigation handled by this process.
        self._semaphore = asyncio.Semaphore(concurrency)

    async def run(self, investigation_id: uuid.UUID) -> None:
        try:
            async with asyncio.timeout(RUN_TIMEOUT_S):
                await self._run(investigation_id)
        except Exception:
            log.exception("investigation_failed", investigation_id=str(investigation_id))
            await self._update(
                investigation_id,
                status=InvestigationStatus.FAILED,
                finished_at=datetime.now(UTC),
            )

    async def _run(self, investigation_id: uuid.UUID) -> None:
        async with self.sessions() as session:
            # Claim the job atomically so it cannot run twice.
            claimed = (
                await session.execute(
                    update(Investigation)
                    .where(
                        Investigation.id == investigation_id,
                        Investigation.status == InvestigationStatus.PENDING,
                    )
                    .values(status=InvestigationStatus.RUNNING)
                    .returning(Investigation.domain, Investigation.allowed_tier)
                )
            ).first()
            await session.commit()
        if claimed is None:
            return

        ctx = self._context_factory(validate_domain(claimed.domain), claimed.allowed_tier)
        runs = await self._collect(investigation_id, ctx)
        await self._persist(investigation_id, ctx, runs)

    async def _collect(
        self, investigation_id: uuid.UUID, ctx: InvestigationContext
    ) -> list[CollectorRun]:
        tracker = _ProgressTracker(self, investigation_id)
        await tracker.save()

        async def execute(collector: BaseCollector) -> CollectorRun:
            # The semaphore is taken after the dependencies, so waiting never blocks.
            async with self._semaphore:
                await tracker.started(collector)
                run = await run_collector(
                    collector, replace(ctx, report=tracker.reporter(collector))
                )
            await finish(collector, run)
            return run

        async def finish(collector: BaseCollector, run: CollectorRun) -> None:
            stats: dict[str, int] = {}
            if collector.provides_discoveries:
                found = [a for a in run.result.assets if a.type is AssetType.SUBDOMAIN]
                for asset in found:
                    archived = asset.attributes.get("archived_urls", 0)
                    ctx.discoveries.add(asset.value, collector.name, archived)
                stats = {"found": len({a.value for a in found})}
            await tracker.finished(collector, run, stats, len(ctx.discoveries))
            log.info(
                "collector_finished",
                investigation_id=str(investigation_id),
                collector=collector.name,
                status=run.status.value,
                duration_ms=run.duration_ms,
            )

        return await run_dag(self.collectors, execute, results=ctx.results, on_skip=finish)

    async def _update(self, investigation_id: uuid.UUID, **values: Any) -> None:
        async with self.sessions() as session:
            await session.execute(
                update(Investigation).where(Investigation.id == investigation_id).values(**values)
            )
            await session.commit()

    async def _persist(
        self, investigation_id: uuid.UUID, ctx: InvestigationContext, runs: list[CollectorRun]
    ) -> None:
        namespaces = {c.name: c.namespace for c in self.collectors}
        facts = {namespaces[r.name]: sanitize(r.result.raw) for r in runs}
        sources = {c.name for c in self.collectors if c.provides_discoveries}
        assets, ids = _merge_assets(investigation_id, ctx, runs, sources)
        relations = _merge_relations(investigation_id, ids, runs)
        evidence = [
            {
                "investigation_id": investigation_id,
                "collector": run.name,
                "payload": facts[namespaces[run.name]],
                "duration_ms": run.duration_ms,
            }
            for run in runs
        ]
        findings = [
            _finding_row(investigation_id, ids, ctx.target, match)
            for match in evaluate(with_https_offer(facts))
        ]
        succeeded = any(run.status is RunStatus.DONE for run in runs)

        async with self.sessions() as session:
            for model, rows in (
                (Asset, assets),
                (Relation, relations),
                (RawEvidence, evidence),
                (Finding, findings),
            ):
                for start in range(0, len(rows), _BATCH_SIZE):
                    statement = insert(model).values(rows[start : start + _BATCH_SIZE])
                    await session.execute(statement.on_conflict_do_nothing())
            await session.execute(
                update(Investigation)
                .where(Investigation.id == investigation_id)
                .values(
                    status=InvestigationStatus.DONE if succeeded else InvestigationStatus.FAILED,
                    progress=100,
                    finished_at=datetime.now(UTC),
                )
            )
            await session.commit()


def _key(ref: AssetRef) -> AssetKey:
    return ref.type.value, sanitize(ref.value)


def _merge_assets(
    investigation_id: uuid.UUID,
    ctx: InvestigationContext,
    runs: list[CollectorRun],
    sources: set[str],
) -> tuple[list[dict[str, Any]], dict[AssetKey, uuid.UUID]]:
    """One row per (type, value); attributes from all collectors are combined."""
    merged: dict[AssetKey, dict[str, Any]] = {
        (AssetType.DOMAIN.value, name): {}
        for name in (ctx.target.fqdn, ctx.target.registrable_domain)
    }
    # Noise is only known once all sources have reported and DNS was checked. Relations
    # of dropped names are dropped too, because they have no asset id.
    dropped = {*ctx.discoveries.discarded, *ctx.discoveries.over_limit}
    noise = {(AssetType.SUBDOMAIN.value, name) for name in dropped}
    for run in runs:
        for asset in run.result.assets:
            if run.name in sources and _key(asset) in noise:
                continue
            _merge_attributes(merged.setdefault(_key(asset), {}), sanitize(asset.attributes))
    ids = {key: uuid.uuid4() for key in merged}
    rows = [
        {
            "id": ids[key],
            "investigation_id": investigation_id,
            "type": key[0],
            "value": key[1],
            "attributes": attributes,
        }
        for key, attributes in merged.items()
    ]
    return rows, ids


def _merge_attributes(target: dict[str, Any], new: dict[str, Any]) -> None:
    """Later values win, except `sources`, which accumulates across collectors."""
    sources = sorted({*target.get("sources", []), *new.get("sources", [])})
    target.update(new)
    if sources:
        target["sources"] = sources


def _merge_relations(
    investigation_id: uuid.UUID, ids: dict[AssetKey, uuid.UUID], runs: list[CollectorRun]
) -> list[dict[str, Any]]:
    edges: dict[tuple[uuid.UUID, uuid.UUID, str], None] = {}
    for run in runs:
        for relation in run.result.relations:
            source, target = ids.get(_key(relation.source)), ids.get(_key(relation.target))
            if source and target:
                edges[(source, target, relation.type.value)] = None
    return [
        {
            "investigation_id": investigation_id,
            "source_asset_id": source,
            "target_asset_id": target,
            "type": kind,
        }
        for source, target, kind in edges
    ]


def _finding_row(
    investigation_id: uuid.UUID,
    ids: dict[AssetKey, uuid.UUID],
    target: DomainTarget,
    match: Match,
) -> dict[str, Any]:
    rule = match.rule
    subject = finding_subject(rule.category, target.fqdn, target.registrable_domain)
    subject_id = ids[(AssetType.DOMAIN.value, subject)]
    affected = _affected_ids(ids, match.affected) or [subject_id]
    return {
        "investigation_id": investigation_id,
        "asset_id": subject_id,
        "rule_id": rule.id,
        "category": rule.category,
        "severity": rule.severity,
        "confidence": rule.confidence,
        "title_tr": rule.title_tr,
        "title_en": rule.title_en,
        "evidence": {**match.evidence, AFFECTED_KEY: [str(i) for i in affected]},
        "explanation_tr": rule.why_it_matters_tr,
        "explanation_en": rule.why_it_matters_en,
        "remediation_tr": rule.remediation_tr,
        "remediation_en": rule.remediation_en,
    }


def finding_subject(category: str, fqdn: str, registrable_domain: str) -> str:
    """Registration and subdomain findings are about the registered domain."""
    return registrable_domain if category in {"domain", "subdomain"} else fqdn


# Asset types a listed host or address can be; the first existing one wins.
AFFECTED_TYPES = (AssetType.SUBDOMAIN, AssetType.DOMAIN, AssetType.IP, AssetType.MX, AssetType.NS)


def _affected_ids(ids: dict[AssetKey, uuid.UUID], values: Sequence[str]) -> list[uuid.UUID]:
    found: dict[uuid.UUID, None] = {}
    for value in values:
        for kind in AFFECTED_TYPES:
            if (asset_id := ids.get((kind.value, value.lower().rstrip(".")))) is not None:
                found[asset_id] = None
                break
    return list(found)
