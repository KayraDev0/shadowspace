from fastapi import APIRouter
from sqlalchemy import case, select

from app.analyzers.risk_engine import default_rules
from app.api.deps import ExistingInvestigation, Limit, Offset, Session
from app.api.queries import count
from app.models import Finding
from app.models.enums import Severity
from app.schemas.api import FindingList, FindingOut

router = APIRouter(prefix="/api/investigations/{investigation_id}", tags=["findings"])

_SEVERITY_RANK = case(
    {severity.value: rank for rank, severity in enumerate(Severity)}, value=Finding.severity
)


@router.get("/findings", response_model=FindingList)
async def list_findings(
    investigation: ExistingInvestigation,
    session: Session,
    severity: Severity | None = None,
    category: str | None = None,
    limit: Limit = 100,
    offset: Offset = 0,
) -> FindingList:
    """Most severe first."""
    where = [Finding.investigation_id == investigation.id]
    if severity is not None:
        where.append(Finding.severity == severity)
    if category is not None:
        where.append(Finding.category == category)
    rows = await session.scalars(
        select(Finding)
        .where(*where)
        .order_by(_SEVERITY_RANK.desc(), Finding.rule_id, Finding.id)
        .limit(limit)
        .offset(offset)
    )
    references = {rule.id: rule.references for rule in default_rules()}
    return FindingList(
        items=[
            FindingOut.model_validate(row).model_copy(
                update={"references": references.get(row.rule_id, [])}
            )
            for row in rows
        ],
        total=await count(session, Finding, *where),
        limit=limit,
        offset=offset,
    )
