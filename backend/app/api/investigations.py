from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, HTTPException
from sqlalchemy import delete, func, select, update
from sqlalchemy.exc import IntegrityError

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
from app.core.tiers import Tier
from app.core.validation import DomainValidationError, validate_domain
from app.models import Asset, Finding, Investigation
from app.models.enums import InvestigationStatus, Tier2Outcome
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
    StopResult,
)
from app.schemas.verification import Tier2AuditOut
from app.services import tier2_audit, verification
from app.services.context import tier2_limits_from
from app.services.investigation_runner import initial_collector_status
from app.services.queue import QueueUnavailableError
from app.services.registry import for_tier
from app.services.scan_limits import changed_limits
from app.services.scan_state import graded_facts, load_raw_facts, scan_grades

router = APIRouter(prefix="/api/investigations", tags=["investigations"])

DEFAULT_TIER = 1
_MAX_LISTED_NAMES = 100


@router.post(
    "",
    status_code=202,
    response_model=InvestigationSummary,
    responses={
        403: {"description": "Tier 2 not allowed for this domain"},
        409: {"description": "a Tier 2 scan of this domain is already pending or running"},
        422: {"model": DomainRejected},
        503: {"description": "job queue unavailable"},
    },
)
async def create_investigation(
    body: InvestigationCreate,
    session: Session,
    queue: Queue,
    collectors: Collectors,
    settings: AppSettings,
) -> Investigation:
    try:
        target = validate_domain(body.domain)
    except DomainValidationError as exc:
        detail = {"code": exc.code.value, "message": "invalid domain"}
        raise HTTPException(status_code=422, detail=detail) from exc
    tier = body.allowed_tier
    if tier >= Tier.ACTIVE:
        # The UI is not trusted: consent (and verification, when required) is checked
        # here, and the TXT record once more when the scan starts.
        if not body.tier2_consent:
            raise _forbidden("tier2_consent_required")
        if settings.tier2_require_verification:
            found = await verification.eligibility(session, target)
            if not found.eligible:
                raise _forbidden(found.reason or "tier2_not_verified")
    investigation = Investigation(
        domain=target.fqdn,
        registrable_domain=target.registrable_domain,
        allowed_tier=tier,
        collector_status=initial_collector_status(for_tier(collectors, tier)),
    )
    session.add(investigation)
    try:
        await session.flush()
        if tier >= Tier.ACTIVE:
            session.add(
                tier2_audit.new_record(
                    investigation.id,
                    target.fqdn,
                    datetime.now(UTC),
                    {
                        **tier2_limits_from(settings).as_dict(),
                        "tier2_require_verification": settings.tier2_require_verification,
                    },
                )
            )
        await session.commit()
    except IntegrityError as exc:
        await session.rollback()
        detail = {
            "code": "tier2_already_running",
            "message": "a Tier 2 scan of this domain is already pending or running",
        }
        raise HTTPException(status_code=409, detail=detail) from exc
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


def _forbidden(code: str) -> HTTPException:
    return HTTPException(status_code=403, detail={"code": code, "message": code})


@router.post(
    "/{investigation_id}/stop",
    status_code=202,
    response_model=StopResult,
    responses={409: {"description": "the investigation is not running"}},
)
async def stop_investigation(
    investigation: ExistingInvestigation, session: Session, queue: Queue
) -> StopResult:
    """Stop a scan; whatever it collected until then is kept and evaluated."""
    if investigation.status is InvestigationStatus.PENDING:
        # Not started yet: the runner only claims pending investigations.
        stopped = await session.scalar(
            update(Investigation)
            .where(
                Investigation.id == investigation.id,
                Investigation.status == InvestigationStatus.PENDING,
            )
            .values(status=InvestigationStatus.STOPPED, finished_at=datetime.now(UTC))
            .returning(Investigation.id)
        )
        await session.commit()
        if stopped is not None:
            await tier2_audit.seal(session, investigation.id, Tier2Outcome.STOPPED, stopped=True)
            return StopResult(status=InvestigationStatus.STOPPED)
        await session.refresh(investigation)
    if investigation.status is not InvestigationStatus.RUNNING:
        detail = {"code": "not_running", "message": "the investigation is not running"}
        raise HTTPException(status_code=409, detail=detail)
    try:
        await queue.request_stop(investigation.id)
    except QueueUnavailableError as exc:
        detail = {"code": "queue_unavailable", "message": "job queue is unavailable"}
        raise HTTPException(status_code=503, detail=detail) from exc
    return StopResult(status=InvestigationStatus.RUNNING)


@router.delete(
    "/{investigation_id}",
    status_code=204,
    responses={409: {"description": "the investigation is still pending or running"}},
)
async def delete_investigation(investigation: ExistingInvestigation, session: Session) -> None:
    """Delete a scan with its assets, relations, findings and raw evidence.

    The database cascades the delete to the scan's data. A Tier 2 audit record is
    append-only and has no foreign key to the scan, so it stays. A pending or running scan
    has to be stopped first: its worker would still write results.
    """
    deleted = await session.scalar(
        delete(Investigation)
        .where(
            Investigation.id == investigation.id,
            Investigation.status.not_in((InvestigationStatus.PENDING, InvestigationStatus.RUNNING)),
        )
        .returning(Investigation.id)
    )
    if deleted is None:
        await session.rollback()
        detail = {"code": "investigation_running", "message": "stop the scan before deleting it"}
        raise HTTPException(status_code=409, detail=detail)
    await session.commit()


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
    # A stopped scan is graded on what it collected; its categories show missing data.
    if investigation.status in (InvestigationStatus.DONE, InvestigationStatus.STOPPED):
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
    audit = await tier2_audit.load(session, investigation.id)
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
        tier2=Tier2AuditOut.model_validate(audit) if audit is not None else None,
    )


def _preview(fact: Any) -> Any:
    """Shorten long name lists; the full ones are in the finding evidence."""
    if isinstance(fact, dict) and isinstance(fact.get("names"), list):
        return {**fact, "names": fact["names"][:_MAX_LISTED_NAMES]}
    return fact
