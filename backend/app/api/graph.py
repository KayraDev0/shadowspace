import uuid
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.analyzers.risk_engine import default_rules
from app.api.deps import Collectors, ExistingInvestigation, Session
from app.api.diff import comparison_base
from app.collectors.base import BaseCollector
from app.models import Investigation
from app.models.enums import Confidence
from app.schemas.diff import Change
from app.schemas.graph import GraphOut, GroupMode, NodeKind
from app.services.diff import DiffOptions, diff_scans
from app.services.graph import GraphOptions, build_graph, load_graph_input
from app.services.scan_data import load_scan

# Every asset change, so the counts inside groups are complete.
_MARK_LIMIT = 100_000


async def _change_marks(
    session: AsyncSession,
    investigation: Investigation,
    collectors: list[BaseCollector],
    base: uuid.UUID | None,
    include_low: bool,
) -> dict[tuple[str, str], str]:
    """(type, value) -> "new" | "changed" for comparable assets; none without a base scan."""
    try:
        other = await comparison_base(session, investigation, base)
    except HTTPException:
        # The Changes tab explains why; the graph just stays unmarked.
        return {}
    diff = diff_scans(
        await load_scan(session, investigation, collectors),
        await load_scan(session, other, collectors),
        default_rules(),
        collectors,
        DiffOptions(include_low_confidence=include_low, asset_limit=_MARK_LIMIT),
    )
    return {
        (a.type, a.value): a.change.value
        for a in diff.assets
        if a.comparable and a.change in {Change.NEW, Change.CHANGED}
    }


router = APIRouter(prefix="/api/investigations/{investigation_id}", tags=["graph"])


@router.get("/graph", response_model=GraphOut)
async def get_graph(
    investigation: ExistingInvestigation,
    session: Session,
    collectors: Collectors,
    types: Annotated[list[NodeKind] | None, Query()] = None,
    min_confidence: Confidence = Confidence.MEDIUM,
    with_findings: bool = False,
    group: Annotated[list[GroupMode] | None, Query()] = None,
    # Group keys (`GraphGroup.key`) to draw member by member.
    expand: Annotated[list[str] | None, Query(max_length=50)] = None,
    max_nodes: Annotated[int, Query(ge=50, le=5000)] = 1000,
    # Mark what is new or changed since `base` (default: the previous finished scan).
    changes: bool = False,
    base: uuid.UUID | None = None,
) -> GraphOut:
    """Nodes and edges of the footprint graph; large scans are grouped on the server."""
    marks = (
        await _change_marks(
            session, investigation, collectors, base, min_confidence is Confidence.LOW
        )
        if changes
        else None
    )
    options = GraphOptions(
        kinds=frozenset(types) if types else None,
        min_confidence=min_confidence,
        with_findings=with_findings,
        group=frozenset(group or [GroupMode.AUTO]),
        expand=frozenset(expand or []),
        max_nodes=max_nodes,
        changes=marks,
    )
    return build_graph(await load_graph_input(session, investigation), options)
