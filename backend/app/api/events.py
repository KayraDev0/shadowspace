"""Live progress as Server-Sent Events.

The worker runs in another process and records progress on the investigation row, so the
stream polls that row. A reconnecting client simply receives the current state again.
"""

import asyncio
import uuid
from collections.abc import AsyncIterator, Sequence

import structlog
from fastapi import APIRouter, HTTPException
from fastapi.responses import StreamingResponse
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.api.deps import Collectors, Sessions
from app.api.progress import build_progress
from app.collectors.base import BaseCollector
from app.core.tiers import Tier
from app.models import Investigation, Tier2Audit
from app.models.enums import InvestigationStatus
from app.schemas.api import InvestigationProgress, Tier2Live

log = structlog.get_logger()

router = APIRouter(prefix="/api/investigations", tags=["events"])

POLL_INTERVAL_S = 1.0
# Comment lines keep proxies from closing an idle stream.
HEARTBEAT_S = 15.0
_RETRY_MS = 3000
_FINISHED = (InvestigationStatus.DONE, InvestigationStatus.FAILED, InvestigationStatus.STOPPED)


async def _load(
    sessions: async_sessionmaker[AsyncSession],
    investigation_id: uuid.UUID,
    collectors: Sequence[BaseCollector],
) -> InvestigationProgress | None:
    # A short session per poll: an open stream must not hold a database connection.
    async with sessions() as session:
        row = await session.get(Investigation, investigation_id)
        if row is None:
            return None
        tier2 = None
        if row.allowed_tier >= Tier.ACTIVE:
            # The runner records a failed start-of-scan re-check here before collecting.
            audit = (
                await session.execute(
                    select(Tier2Audit.outcome, Tier2Audit.recheck_error).where(
                        Tier2Audit.investigation_id == investigation_id
                    )
                )
            ).first()
            if audit is not None:
                tier2 = Tier2Live(outcome=audit.outcome, recheck_error=audit.recheck_error)
        return build_progress(row, collectors, tier2)


async def stream_progress(
    sessions: async_sessionmaker[AsyncSession],
    investigation_id: uuid.UUID,
    collectors: Sequence[BaseCollector],
    first: InvestigationProgress,
    interval_s: float = POLL_INTERVAL_S,
) -> AsyncIterator[str]:
    """`progress` events on every change, then one `end` event when the scan is over."""
    yield f"retry: {_RETRY_MS}\n\n"
    current: InvestigationProgress | None = first
    sent = ""
    quiet_s = 0.0
    while current is not None:
        data = current.model_dump_json()
        finished = current.status in _FINISHED
        if finished:
            yield f"event: end\ndata: {data}\n\n"
            return
        if data != sent:
            sent, quiet_s = data, 0.0
            yield f"event: progress\ndata: {data}\n\n"
        elif quiet_s >= HEARTBEAT_S:
            quiet_s = 0.0
            yield ": keep-alive\n\n"
        await asyncio.sleep(interval_s)
        quiet_s += interval_s
        try:
            current = await _load(sessions, investigation_id, collectors)
        except (SQLAlchemyError, OSError):
            log.warning("event_stream_database_error", investigation_id=str(investigation_id))
            return  # the client reconnects


@router.get(
    "/{investigation_id}/events",
    response_class=StreamingResponse,
    responses={
        200: {
            "description": "`progress` and `end` events carrying InvestigationProgress",
            "model": InvestigationProgress,
        }
    },
)
async def investigation_events(
    investigation_id: uuid.UUID, sessions: Sessions, collectors: Collectors
) -> StreamingResponse:
    first = await _load(sessions, investigation_id, collectors)
    if first is None:
        raise HTTPException(status_code=404, detail="investigation not found")
    return StreamingResponse(
        stream_progress(sessions, investigation_id, collectors, first),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )
