"""ARQ worker: `arq app.worker.WorkerSettings`. Run exactly one (see services/queue.py)."""

import uuid
from typing import Any, ClassVar

from arq.connections import RedisSettings
from arq.worker import Function, func

from app.analyzers.risk_engine import default_rules
from app.core.config import TIER2_MAX_TIME_BUDGET_S, get_settings
from app.core.db import get_engine, get_sessionmaker
from app.core.logging import configure_logging
from app.services.context import context_factory
from app.services.investigation_runner import RUN_TIMEOUT_S, InvestigationRunner
from app.services.queue import (
    JOB_NAME,
    MAX_ATTEMPTS,
    RedisStopSignal,
    count_attempt,
    mark_interrupted,
    recover_unfinished,
)
from app.services.registry import build_collectors

_MAX_JOBS = 4


async def run_investigation(ctx: dict[str, Any], investigation_id: str) -> None:
    runner: InvestigationRunner = ctx["runner"]
    key = uuid.UUID(investigation_id)
    if await count_attempt(ctx["redis"], key) > MAX_ATTEMPTS:
        await mark_interrupted(runner.sessions, key)
        return
    await runner.run(key)


async def startup(ctx: dict[str, Any]) -> None:
    settings = get_settings()
    configure_logging(settings.log_level, settings.log_json)
    default_rules()  # fail at startup if a rule file is invalid
    clients = context_factory(settings, ctx["redis"])
    ctx["clients"] = clients
    sessions = get_sessionmaker()
    ctx["runner"] = InvestigationRunner(
        sessions,
        build_collectors(),
        await clients.__aenter__(),
        settings.collector_concurrency,
        stop_signal=RedisStopSignal(ctx["redis"]),
    )
    await recover_unfinished(sessions, ctx["redis"])


async def shutdown(ctx: dict[str, Any]) -> None:
    if "clients" in ctx:
        await ctx["clients"].__aexit__(None, None, None)
    await get_engine().dispose()


class WorkerSettings:
    functions: ClassVar[list[Function]] = [func(run_investigation, name=JOB_NAME)]
    on_startup = startup
    on_shutdown = shutdown
    redis_settings = RedisSettings.from_dsn(get_settings().redis_url)
    max_jobs = _MAX_JOBS
    # The runner stops itself first, so the row is always marked failed.
    job_timeout = RUN_TIMEOUT_S + TIER2_MAX_TIME_BUDGET_S + 60
    # Attempts are counted by `run_investigation`; this only has to be higher.
    max_tries = MAX_ATTEMPTS + 2
    keep_result = 0
