from fastapi import APIRouter

from app.analyzers.risk_engine import default_rules
from app.api.deps import Collectors, ExistingInvestigation, Session
from app.api.diff import previous_scan
from app.models.enums import InvestigationStatus
from app.schemas.diff import DiffOut
from app.schemas.report import ReportOut
from app.services import tier2_audit
from app.services.diff import diff_scans
from app.services.report import build_report
from app.services.scan_data import load_scan

router = APIRouter(prefix="/api/investigations/{investigation_id}", tags=["reports"])


@router.get("/report", response_model=ReportOut)
async def get_report(
    investigation: ExistingInvestigation, session: Session, collectors: Collectors
) -> ReportOut:
    """The printable report; changes are against the previous finished scan, if any."""
    rules = default_rules()
    scan = await load_scan(session, investigation, collectors)
    diff: DiffOut | None = None
    if investigation.status is InvestigationStatus.DONE:
        base = await previous_scan(session, investigation)
        if base is not None:
            diff = diff_scans(scan, await load_scan(session, base, collectors), rules, collectors)
    audit = await tier2_audit.load(session, investigation.id)
    return build_report(scan, rules, collectors, diff, audit)
