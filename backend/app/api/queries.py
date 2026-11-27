import uuid
from collections.abc import Sequence
from typing import Any

from sqlalchemy import ColumnElement, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import Finding
from app.schemas.api import SeverityCounts


async def count(session: AsyncSession, model: Any, *where: ColumnElement[bool]) -> int:
    statement = select(func.count()).select_from(model).where(*where)
    return (await session.execute(statement)).scalar_one()


async def severity_counts(
    session: AsyncSession, investigation_ids: Sequence[uuid.UUID]
) -> dict[uuid.UUID, SeverityCounts]:
    """One grouped query for any number of investigations."""
    statement = (
        select(Finding.investigation_id, Finding.severity, func.count())
        .where(Finding.investigation_id.in_(investigation_ids))
        .group_by(Finding.investigation_id, Finding.severity)
    )
    result = {key: SeverityCounts() for key in investigation_ids}
    for investigation_id, severity, total in await session.execute(statement):
        setattr(result[investigation_id], severity.value, total)
    return result
