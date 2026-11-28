"""The append-only audit record of each Tier 2 scan (`Tier2Audit`).

Created with the investigation (consent time), completed with the re-check of the TXT record
and finally sealed (`finalized_at`) when the scan ends. Sealed records are never changed: a
database trigger refuses updates and deletes. There is no API that changes them.
"""

import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.models import Tier2Audit
from app.models.enums import Tier2Outcome
from app.services.verification import Recheck


async def load(session: AsyncSession, investigation_id: uuid.UUID) -> Tier2Audit | None:
    return await session.scalar(
        select(Tier2Audit).where(Tier2Audit.investigation_id == investigation_id)
    )


def new_record(
    investigation_id: uuid.UUID, domain: str, consent_at: datetime, limits: Mapping[str, Any]
) -> Tier2Audit:
    return Tier2Audit(
        investigation_id=investigation_id,
        domain=domain,
        consent_at=consent_at,
        outcome=Tier2Outcome.PENDING,
        methods=[],
        queries={},
        limits=dict(limits),
        stopped=False,
    )


def apply_recheck(audit: Tier2Audit, recheck: Recheck) -> None:
    row = recheck.verification
    audit.recheck_at = recheck.checked_at
    audit.recheck_ok = recheck.grant is not None
    audit.recheck_error = recheck.error
    if row is not None:
        audit.verification_id = row.id
        audit.verified_domain = row.domain
        audit.verified_at = row.verified_at
        audit.verified_by = row.verified_by
    if recheck.grant is not None:
        audit.verified_by = recheck.grant.verified_by


async def finalize(
    sessions: async_sessionmaker[AsyncSession],
    investigation_id: uuid.UUID,
    outcome: Tier2Outcome,
    **values: Any,
) -> None:
    async with sessions() as session:
        await seal(session, investigation_id, outcome, **values)


async def seal(
    session: AsyncSession, investigation_id: uuid.UUID, outcome: Tier2Outcome, **values: Any
) -> None:
    """Seal the record; a record that is already sealed stays as it is."""
    await session.execute(
        update(Tier2Audit)
        .where(
            Tier2Audit.investigation_id == investigation_id,
            Tier2Audit.finalized_at.is_(None),
        )
        .values(outcome=outcome, finalized_at=datetime.now(UTC), **values)
    )
    await session.commit()
