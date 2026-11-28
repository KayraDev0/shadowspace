"""Persistent job queue (Redis + ARQ) and recovery of unfinished investigations.

Recovery assumes a **single worker process**: when it starts, nothing else can be running a
job, so every unfinished investigation is safe to start again from the beginning. Results
are written in one transaction at the end, so a restart never leaves partial data behind.
"""

import uuid
from datetime import UTC, datetime
from typing import Protocol

import structlog
from arq.connections import ArqRedis
from arq.constants import (
    default_queue_name,
    in_progress_key_prefix,
    job_key_prefix,
    result_key_prefix,
    retry_key_prefix,
)
from redis.exceptions import RedisError
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.models import Investigation
from app.models.enums import InvestigationStatus, Tier2Outcome
from app.services import tier2_audit

log = structlog.get_logger()

JOB_NAME = "run_investigation"
MAX_ATTEMPTS = 3
_ATTEMPTS_TTL_S = 7 * 24 * 3600
_UNFINISHED = (InvestigationStatus.PENDING, InvestigationStatus.RUNNING)


class QueueUnavailableError(Exception):
    pass


class JobQueue(Protocol):
    async def enqueue(self, investigation_id: uuid.UUID) -> None: ...

    async def request_stop(self, investigation_id: uuid.UUID) -> None: ...


def create_redis(url: str) -> ArqRedis:
    """Connects lazily, so the API can start while Redis is down."""
    client: ArqRedis = ArqRedis.from_url(url, socket_connect_timeout=2, socket_timeout=5)
    return client


def job_id(investigation_id: uuid.UUID) -> str:
    # A fixed id per investigation makes ARQ ignore duplicate enqueues.
    return f"investigation:{investigation_id}"


def stop_key(investigation_id: uuid.UUID) -> str:
    return f"shadowspace:stop:{investigation_id}"


_STOP_TTL_S = 2 * 3600


def attempts_key(investigation_id: uuid.UUID) -> str:
    return f"shadowspace:attempts:{investigation_id}"


class ArqJobQueue:
    def __init__(self, redis: ArqRedis) -> None:
        self._redis = redis

    async def enqueue(self, investigation_id: uuid.UUID) -> None:
        try:
            await self._redis.enqueue_job(
                JOB_NAME, str(investigation_id), _job_id=job_id(investigation_id)
            )
        except (RedisError, OSError, TimeoutError) as exc:
            raise QueueUnavailableError(type(exc).__name__) from exc

    async def request_stop(self, investigation_id: uuid.UUID) -> None:
        try:
            await self._redis.set(stop_key(investigation_id), "1", ex=_STOP_TTL_S)
        except (RedisError, OSError, TimeoutError) as exc:
            raise QueueUnavailableError(type(exc).__name__) from exc


class RedisStopSignal:
    """Read by the runner while a scan runs (see `InvestigationRunner._watch_stop`)."""

    def __init__(self, redis: ArqRedis) -> None:
        self._redis = redis

    async def requested(self, investigation_id: uuid.UUID) -> bool:
        return bool(await self._redis.exists(stop_key(investigation_id)))


async def count_attempt(redis: ArqRedis, investigation_id: uuid.UUID) -> int:
    key = attempts_key(investigation_id)
    attempt = int(await redis.incr(key))
    await redis.expire(key, _ATTEMPTS_TTL_S)
    return attempt


async def _forget_job(redis: ArqRedis, investigation_id: uuid.UUID) -> None:
    """Drop ARQ's state for a job, e.g. the in-progress lock left by a killed worker."""
    name = job_id(investigation_id)
    await redis.delete(
        *(
            prefix + name
            for prefix in (
                job_key_prefix,
                in_progress_key_prefix,
                retry_key_prefix,
                result_key_prefix,
            )
        )
    )
    await redis.zrem(default_queue_name, name)


async def recover_unfinished(
    sessions: async_sessionmaker[AsyncSession], redis: ArqRedis
) -> list[uuid.UUID]:
    """Queue every pending or running investigation again. Call only at worker startup."""
    async with sessions() as session:
        ids = list(
            await session.scalars(
                select(Investigation.id)
                .where(Investigation.status.in_(_UNFINISHED))
                .order_by(Investigation.created_at)
            )
        )
        if ids:
            await session.execute(
                update(Investigation)
                .where(Investigation.id.in_(ids))
                .values(status=InvestigationStatus.PENDING, progress=0)
            )
        await session.commit()
    queue = ArqJobQueue(redis)
    for investigation_id in ids:
        await _forget_job(redis, investigation_id)
        await queue.enqueue(investigation_id)
        log.info("investigation_requeued", investigation_id=str(investigation_id))
    return ids


async def mark_interrupted(
    sessions: async_sessionmaker[AsyncSession], investigation_id: uuid.UUID
) -> None:
    """Give up on an investigation that keeps being cut off."""
    async with sessions() as session:
        row = await session.get(Investigation, investigation_id)
        if row is None or row.status not in _UNFINISHED:
            return
        row.collector_status = {
            name: state
            if state["status"] in {"done", "skipped"}
            else {**state, "status": "error", "errors": ["interrupted"]}
            for name, state in row.collector_status.items()
        }
        row.status = InvestigationStatus.FAILED
        row.finished_at = datetime.now(UTC)
        await session.commit()
    await tier2_audit.finalize(sessions, investigation_id, Tier2Outcome.FAILED)
