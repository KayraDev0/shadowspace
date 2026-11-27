"""A real ARQ worker against the test Redis database."""

import asyncio
import uuid
from typing import Any

from arq.connections import ArqRedis
from arq.constants import default_queue_name, in_progress_key_prefix
from arq.worker import Worker
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.models import Investigation
from app.models.enums import InvestigationStatus
from app.services.queue import (
    MAX_ATTEMPTS,
    ArqJobQueue,
    attempts_key,
    job_id,
    recover_unfinished,
)
from app.worker import WorkerSettings

Sessions = async_sessionmaker[AsyncSession]


class RecordingRunner:
    def __init__(self, sessions: Sessions, *, hang: bool = False) -> None:
        self.sessions = sessions
        self.hang = hang
        self.runs: list[uuid.UUID] = []
        self.started = asyncio.Event()

    async def run(self, investigation_id: uuid.UUID) -> None:
        self.runs.append(investigation_id)
        self.started.set()
        if self.hang:
            await asyncio.Event().wait()


def build_worker(redis: ArqRedis, runner: RecordingRunner, **kwargs: Any) -> Worker:
    return Worker(
        functions=WorkerSettings.functions,
        redis_pool=redis,
        ctx={"runner": runner},
        handle_signals=False,
        poll_delay=0.01,
        keep_result=0,
        max_tries=WorkerSettings.max_tries,
        **kwargs,
    )


async def add_row(
    sessions: Sessions, status: InvestigationStatus = InvestigationStatus.PENDING
) -> uuid.UUID:
    async with sessions() as session:
        row = Investigation(
            domain="example.com",
            registrable_domain="example.com",
            status=status,
            progress=40,
            collector_status={
                "rdap": {"status": "done", "tier": 0, "duration_ms": 5, "errors": []},
                "dns": {"status": "running", "tier": 1, "duration_ms": None, "errors": []},
            },
        )
        session.add(row)
        await session.commit()
        return row.id


async def load(sessions: Sessions, investigation_id: uuid.UUID) -> Investigation:
    async with sessions() as session:
        row = await session.get(Investigation, investigation_id)
        assert row is not None
        return row


async def test_queued_job_is_run_once(redis_client: ArqRedis, db_sessions: Sessions) -> None:
    runner = RecordingRunner(db_sessions)
    investigation_id = uuid.uuid4()
    queue = ArqJobQueue(redis_client)
    await queue.enqueue(investigation_id)
    await queue.enqueue(investigation_id)  # duplicate is ignored
    await build_worker(redis_client, runner, burst=True).main()
    assert runner.runs == [investigation_id]


async def test_recovery_restarts_a_job_left_locked_by_a_killed_worker(
    redis_client: ArqRedis, db_sessions: Sessions
) -> None:
    investigation_id = await add_row(db_sessions, InvestigationStatus.RUNNING)
    await ArqJobQueue(redis_client).enqueue(investigation_id)
    await redis_client.set(in_progress_key_prefix + job_id(investigation_id), b"1", ex=600)

    assert investigation_id in await recover_unfinished(db_sessions, redis_client)
    row = await load(db_sessions, investigation_id)
    assert (row.status, row.progress) == (InvestigationStatus.PENDING, 0)

    runner = RecordingRunner(db_sessions)
    await build_worker(redis_client, runner, burst=True).main()
    assert runner.runs.count(investigation_id) == 1


async def test_recovery_ignores_finished_investigations(
    redis_client: ArqRedis, db_sessions: Sessions
) -> None:
    done = await add_row(db_sessions, InvestigationStatus.DONE)
    failed = await add_row(db_sessions, InvestigationStatus.FAILED)
    assert not {done, failed} & set(await recover_unfinished(db_sessions, redis_client))


async def test_job_cancelled_by_shutdown_stays_queued(
    redis_client: ArqRedis, db_sessions: Sessions
) -> None:
    investigation_id = uuid.uuid4()
    await ArqJobQueue(redis_client).enqueue(investigation_id)
    runner = RecordingRunner(db_sessions, hang=True)
    worker = build_worker(redis_client, runner)
    main = asyncio.create_task(worker.main())
    async with asyncio.timeout(5):
        await runner.started.wait()

    main.cancel()
    for task in worker.tasks.values():
        task.cancel()
    await asyncio.gather(main, *worker.tasks.values(), return_exceptions=True)

    assert await redis_client.zscore(default_queue_name, job_id(investigation_id)) is not None


async def test_gives_up_after_too_many_attempts(
    redis_client: ArqRedis, db_sessions: Sessions
) -> None:
    investigation_id = await add_row(db_sessions, InvestigationStatus.PENDING)
    await redis_client.set(attempts_key(investigation_id), MAX_ATTEMPTS)
    await ArqJobQueue(redis_client).enqueue(investigation_id)
    runner = RecordingRunner(db_sessions)
    await build_worker(redis_client, runner, burst=True).main()

    assert runner.runs == []
    row = await load(db_sessions, investigation_id)
    assert row.status is InvestigationStatus.FAILED
    assert row.collector_status["dns"]["errors"] == ["interrupted"]
    assert row.collector_status["rdap"]["status"] == "done"
