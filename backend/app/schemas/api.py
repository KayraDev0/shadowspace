import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.analyzers.grading import Grade, GradeReason, LimitKind
from app.collectors.base import RunStatus
from app.core.validation import DomainError
from app.models.enums import (
    AssetType,
    Confidence,
    InvestigationStatus,
    RelationType,
    Severity,
    Tier2Outcome,
)
from app.schemas.verification import Tier2AuditOut


class InvestigationCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    domain: str = Field(max_length=1000)
    # 2 only for a verified domain, together with `tier2_consent` (checked by the API and
    # again when the scan starts).
    allowed_tier: Literal[1, 2] = 1
    # "I own this domain or have written permission to test it."
    tier2_consent: bool = False


class ValidationErrorDetail(BaseModel):
    code: DomainError
    message: str


class DomainRejected(BaseModel):
    detail: ValidationErrorDetail


class SeverityCounts(BaseModel):
    info: int = 0
    low: int = 0
    medium: int = 0
    high: int = 0
    critical: int = 0


class InvestigationSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    domain: str
    registrable_domain: str
    allowed_tier: int
    status: InvestigationStatus
    progress: int
    created_at: datetime
    finished_at: datetime | None
    # Sample data from `make tier2-demo SAVE=1`, never a real scan.
    is_demo: bool = False

    @field_validator("is_demo", mode="before")
    @classmethod
    def _unsaved_rows_are_not_demos(cls, value: object) -> bool:
        # The column default only applies on insert; a row not yet flushed reads None.
        return value is True


class InvestigationListItem(InvestigationSummary):
    finding_counts: SeverityCounts


class Page(BaseModel):
    total: int
    limit: int
    offset: int


class InvestigationList(Page):
    items: list[InvestigationListItem]
    # Across all investigations, for the dashboard.
    severity_totals: SeverityCounts


class CollectorState(BaseModel):
    name: str
    tier: int
    status: RunStatus
    duration_ms: int | None
    errors: list[str]
    warnings: list[str] = Field(default_factory=list)
    # Live counters, e.g. `found` for a subdomain source.
    stats: dict[str, int] = Field(default_factory=dict)


class SubdomainProgress(BaseModel):
    # Unique names found so far.
    found: int = 0
    # DNS verification: names to check, checked so far and resolved so far.
    total: int = 0
    checked: int = 0
    resolved: int = 0


class Tier2Live(BaseModel):
    """Tier 2 state while a scan runs: `denied` as soon as the start-of-scan re-check failed."""

    outcome: Tier2Outcome
    recheck_error: str | None = None


class InvestigationProgress(BaseModel):
    status: InvestigationStatus
    progress: int
    collectors: list[CollectorState]
    subdomains: SubdomainProgress
    # Only for scans started with Tier 2.
    tier2: Tier2Live | None = None


class CoverageOut(BaseModel):
    """What a configured limit let through: `selected` of `total`."""

    model_config = ConfigDict(from_attributes=True)

    limit: LimitKind
    selected: int
    total: int
    at_least: bool


class CategoryGradeOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    category: str
    grade: Grade | None
    reason: GradeReason
    worst_severity: Severity | None
    rule_ids: list[str]
    incomplete: bool
    coverage: list[CoverageOut]
    # Hosts judged on HTTP alone because HTTPS could not be seen.
    https_unseen: int


class ChangedLimitOut(BaseModel):
    """A limit this scan ran with that a new scan would not use."""

    model_config = ConfigDict(from_attributes=True)

    setting: str
    used: int
    current: int


class InvestigationDetail(InvestigationSummary):
    collectors: list[CollectorState]
    # Empty until the investigation is done.
    grades: list[CategoryGradeOut]
    finding_counts: SeverityCounts
    asset_counts: dict[str, int]
    # Normalised collector output keyed by namespace: domain, dns, email.
    facts: dict[str, dict[str, Any]]
    changed_limits: list[ChangedLimitOut]
    # Only for scans that asked for Tier 2: the audit record (re-check, queries, stop).
    tier2: Tier2AuditOut | None = None


class StopResult(BaseModel):
    status: InvestigationStatus


class AssetOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    type: AssetType
    value: str
    attributes: dict[str, Any]


class AssetList(Page):
    items: list[AssetOut]


class RelationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    source_asset_id: uuid.UUID
    target_asset_id: uuid.UUID
    type: RelationType


class RelationList(Page):
    items: list[RelationOut]


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    asset_id: uuid.UUID | None
    rule_id: str
    category: str
    severity: Severity
    confidence: Confidence
    title_tr: str
    title_en: str
    evidence: dict[str, Any]
    explanation_tr: str
    explanation_en: str
    remediation_tr: str
    remediation_en: str
    references: list[str] = Field(default_factory=list)


class FindingList(Page):
    items: list[FindingOut]


class Health(BaseModel):
    status: str
    version: str
    database: str
