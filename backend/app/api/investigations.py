from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, HTTPException
from sqlalchemy import func, select, update

from app.api.deps import (
    AppSettings,
    Collectors,
    ExistingInvestigation,
    Limit,
    Offset,
    Queue,
    Session,
)
from app.api.progress import collector_states
from app.api.queries import count, severity_counts
from app.core.validation import DomainValidationError, validate_domain
from app.models import Asset, Finding, Investigation
from app.models.enums import InvestigationStatus
from app.schemas.api import (
    CategoryGradeOut,
    ChangedLimitOut,
    DomainRejected,
    InvestigationCreate,
    InvestigationDetail,
    InvestigationList,
    InvestigationListItem,
    InvestigationSummary,
    SeverityCounts,
)
from app.services.investigation_runner import initial_collector_status
from app.services.queue import QueueUnavailableError
from app.services.scan_limits import changed_limits
from app.services.scan_state import graded_facts, load_raw_facts, scan_grades

router = APIRouter(prefix="/api/investigations", tags=["investigations"])

# Light touch is the maximum until domain ownership verification exists (phase 6).
DEFAULT_TIER = 1
_MAX_LISTED_NAMES = 100


@router.post(
    "",
    status_code=202,
    response_model=InvestigationSummary,
    responses={422: {"model": DomainRejected}, 503: {"description": "job queue unavailable"}},
)
async def create_investigation(
    body: InvestigationCreate, session: Session, queue: Queue, collectors: Collectors
) -> Investigation:
    try:
        target = validate_domain(body.domain)
    except DomainValidationError as exc:
        detail = {"code": exc.code.value, "message": "invalid domain"}
        raise HTTPException(status_code=422, detail=detail) from exc
    investigation = Investigation(
        domain=target.fqdn,
        registrable_domain=target.registrable_domain,
        allowed_tier=DEFAULT_TIER,
        collector_status=initial_collector_status(collectors),
    )
    session.add(investigation)
    await session.commit()
    await session.refresh(investigation)
    # Do not hold a database transaction open while talking to the queue.
    await session.close()
    try:
        await queue.enqueue(investigation.id)
    except QueueUnavailableError as exc:
        await session.execute(
            update(Investigation)
            .where(Investigation.id == investigation.id)
            .values(status=InvestigationStatus.FAILED, finished_at=datetime.now(UTC))
        )
        await session.commit()
        detail = {"code": "queue_unavailable", "message": "job queue is unavailable"}
        raise HTTPException(status_code=503, detail=detail) from exc
    return investigation


@router.get("", response_model=InvestigationList)
async def list_investigations(
    session: Session, limit: Limit = 100, offset: Offset = 0
) -> InvestigationList:
    rows = (
        await session.scalars(
            select(Investigation)
            .order_by(Investigation.created_at.desc(), Investigation.id)
            .limit(limit)
            .offset(offset)
        )
    ).all()
    counts = await severity_counts(session, [row.id for row in rows])
    totals = SeverityCounts()
    for severity, total in await session.execute(
        select(Finding.severity, func.count()).group_by(Finding.severity)
    ):
        setattr(totals, severity.value, total)
    return InvestigationList(
        items=[
            InvestigationListItem(
                **InvestigationSummary.model_validate(row).model_dump(),
                finding_counts=counts[row.id],
            )
            for row in rows
        ],
        total=await count(session, Investigation),
        limit=limit,
        offset=offset,
        severity_totals=totals,
    )


@router.get("/{investigation_id}", response_model=InvestigationDetail)
async def read_investigation(
    investigation: ExistingInvestigation,
    session: Session,
    collectors: Collectors,
    settings: AppSettings,
) -> InvestigationDetail:
    asset_counts = {
        kind: total
        for kind, total in await session.execute(
            select(Asset.type, func.count())
            .where(Asset.investigation_id == investigation.id)
            .group_by(Asset.type)
        )
    }
    raw = await load_raw_facts(session, investigation.id, collectors)
    facts = graded_facts(raw, investigation.collector_status)

    grades: list[CategoryGradeOut] = []
    if investigation.status is InvestigationStatus.DONE:
        findings = (
            await session.scalars(
                select(Finding).where(Finding.investigation_id == investigation.id)
            )
        ).all()
        grades = [
            CategoryGradeOut.model_validate(grade)
            for grade in scan_grades(findings, facts, investigation.collector_status, collectors)
        ]

    # The raw upstream reply is kept as evidence but not needed by the UI.
    public_facts = {
        name: {key: _preview(value) for key, value in data.items() if key != "response"}
        for name, data in facts.items()
    }
    counts = await severity_counts(session, [investigation.id])
    return InvestigationDetail(
        **InvestigationSummary.model_validate(investigation).model_dump(),
        collectors=collector_states(investigation, collectors),
        grades=grades,
        finding_counts=counts[investigation.id],
        asset_counts=asset_counts,
        facts=public_facts,
        changed_limits=[
            ChangedLimitOut.model_validate(item)
            for item in changed_limits(facts, investigation.collector_status, settings)
        ],
    )


def _preview(fact: Any) -> Any:
    """Shorten long name lists; the full ones are in the finding evidence."""
    if isinstance(fact, dict) and isinstance(fact.get("names"), list):
        return {**fact, "names": fact["names"][:_MAX_LISTED_NAMES]}
    return fact
