import uuid
from collections import defaultdict
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query
from sqlalchemy import and_, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.analyzers.risk_engine import default_rules
from app.api.deps import Collectors, ExistingInvestigation, Limit, Offset, Session
from app.api.queries import severity_counts
from app.models import Finding, Investigation
from app.models.enums import InvestigationStatus
from app.schemas.diff import DiffMode, DiffOut, DomainHistory, HistoryGrade, HistoryItem
from app.services.diff import DiffOptions, diff_scans
from app.services.scan_data import load_scan
from app.services.scan_state import graded_facts, load_raw_facts, scan_grades

router = APIRouter(tags=["diff"])


async def previous_scan(
    session: AsyncSession, investigation: Investigation
) -> Investigation | None:
    """The latest finished scan of the same domain started before this one."""
    earlier = Investigation.created_at < investigation.created_at
    if investigation.finished_at is not None:
        # Equal start times happen within one transaction (tests): the one finished first.
        earlier = or_(
            earlier,
            and_(
                Investigation.created_at == investigation.created_at,
                Investigation.id != investigation.id,
                Investigation.finished_at < investigation.finished_at,
            ),
        )
    statement = (
        select(Investigation)
        .where(
            Investigation.domain == investigation.domain,
            Investigation.status == InvestigationStatus.DONE,
            earlier,
        )
        .order_by(Investigation.created_at.desc(), Investigation.finished_at.desc())
        .limit(1)
    )
    return (await session.scalars(statement)).first()


async def comparison_base(
    session: AsyncSession, investigation: Investigation, base_id: uuid.UUID | None
) -> Investigation:
    if investigation.status is not InvestigationStatus.DONE:
        raise HTTPException(status_code=409, detail="investigation_not_finished")
    if base_id is None:
        base = await previous_scan(session, investigation)
        if base is None:
            raise HTTPException(status_code=404, detail="no_previous_scan")
        return base
    base = await session.get(Investigation, base_id)
    if base is None:
        raise HTTPException(status_code=404, detail="base_not_found")
    if base.id == investigation.id:
        raise HTTPException(status_code=400, detail="base_is_same_scan")
    if base.domain != investigation.domain:
        raise HTTPException(status_code=400, detail="base_other_domain")
    if base.status is not InvestigationStatus.DONE:
        raise HTTPException(status_code=409, detail="base_not_finished")
    return base


@router.get("/api/investigations/{investigation_id}/diff", response_model=DiffOut)
async def get_diff(
    investigation: ExistingInvestigation,
    session: Session,
    collectors: Collectors,
    base: uuid.UUID | None = None,
    mode: DiffMode = DiffMode.CURRENT_RULES,
    include_low_confidence: bool = False,
    asset_limit: Annotated[int, Query(ge=1, le=10_000)] = 1000,
) -> DiffOut:
    """What changed since `base`, by default the previous finished scan of the domain."""
    other = await comparison_base(session, investigation, base)
    head = await load_scan(session, investigation, collectors)
    before = await load_scan(session, other, collectors)
    options = DiffOptions(
        mode=mode, include_low_confidence=include_low_confidence, asset_limit=asset_limit
    )
    return diff_scans(head, before, default_rules(), collectors, options)


@router.get("/api/domains/{domain}/history", response_model=DomainHistory)
async def get_history(
    domain: str,
    session: Session,
    collectors: Collectors,
    limit: Limit = 100,
    offset: Offset = 0,
) -> DomainHistory:
    """Scans of a domain, newest first, with the grades their stored findings give."""
    name = domain.strip().lower().rstrip(".")
    where = Investigation.domain == name
    total = await session.scalar(select(func.count()).select_from(Investigation).where(where))
    scans = (
        await session.scalars(
            select(Investigation)
            .where(where)
            .order_by(
                Investigation.created_at.desc(), Investigation.finished_at.desc().nulls_first()
            )
            .limit(limit)
            .offset(offset)
        )
    ).all()
    ids = [scan.id for scan in scans]
    counts = await severity_counts(session, ids)
    findings: dict[uuid.UUID, list[Finding]] = defaultdict(list)
    if ids:
        for finding in await session.scalars(
            select(Finding).where(Finding.investigation_id.in_(ids))
        ):
            findings[finding.investigation_id].append(finding)

    items = []
    for scan in scans:
        grades: list[HistoryGrade] = []
        if scan.status is InvestigationStatus.DONE:
            facts = graded_facts(
                await load_raw_facts(session, scan.id, collectors), scan.collector_status
            )
            grades = [
                HistoryGrade(category=g.category, grade=g.grade)
                for g in scan_grades(findings[scan.id], facts, scan.collector_status, collectors)
            ]
        items.append(
            HistoryItem(
                id=scan.id,
                status=scan.status,
                created_at=scan.created_at,
                finished_at=scan.finished_at,
                allowed_tier=scan.allowed_tier,
                finding_counts=counts[scan.id],
                grades=grades,
            )
        )
    return DomainHistory(domain=name, total=total or 0, limit=limit, offset=offset, items=items)
