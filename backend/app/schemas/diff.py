"""`GET /investigations/{id}/diff` and `GET /domains/{domain}/history`."""

import uuid
from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field

from app.analyzers.grading import Grade, GradeReason
from app.models.enums import Confidence, InvestigationStatus, Severity
from app.schemas.api import CoverageOut, InvestigationSummary, SeverityCounts


class DiffMode(StrEnum):
    # Both scans judged again by today's rules: a rule added since is not a change.
    CURRENT_RULES = "current_rules"
    # The findings each scan stored with the rules of its day.
    STORED = "stored"


class FindingMatching(StrEnum):
    RULES = "rules"  # from the facts, by the rules' `affects`
    STORED_IDS = "stored_ids"
    # Older scans: by the names in the evidence, as the graph does.
    NAMES = "names"
    MIXED = "mixed"


class Change(StrEnum):
    NEW = "new"
    GONE = "gone"
    CHANGED = "changed"
    RESOLVED = "resolved"
    PERSISTING = "persisting"
    SEVERITY_CHANGED = "severity_changed"


class NotComparable(StrEnum):
    """Why something seen in one scan says nothing about the other."""

    # The source did not exist yet, or was not run, in the other scan.
    SOURCE_MISSING = "source_missing"
    # The source failed or returned only part of its data.
    SOURCE_FAILED = "source_failed"
    # A configured limit (hosts, subdomains, addresses) left it out.
    LIMIT = "limit"
    # The host or address was not among those checked.
    NOT_CHECKED = "not_checked"
    # The rule needs data the other scan does not have (an older collector).
    DATA_MISSING = "data_missing"
    # The other scan dropped the name as noise, and its name filtering (`subdomain_dns`
    # facts version) differs from this scan's, or one of the two did not record it.
    METHOD_CHANGED = "method_changed"
    METHOD_UNKNOWN = "method_unknown"
    # Only Tier 2 (active discovery) could find it, and the other scan ran without Tier 2.
    TIER_CHANGED = "tier_changed"


class FindingNote(StrEnum):
    # Stored mode: the base scan has the data but its rules did not report this yet.
    NEW_RULE = "new_rule"
    # Stored mode: the rule itself (e.g. its severity) changed between the scans.
    RULE_UPDATED = "rule_updated"
    # The collector behind the category computes its facts differently now.
    METHOD_CHANGED = "method_changed"
    # A scan predates recorded collector versions: the change may come from the method.
    METHOD_UNKNOWN = "method_unknown"


class AssetRefOut(BaseModel):
    type: str
    value: str


class AttributeChange(BaseModel):
    # addresses, cname_chain, status, http_status, tls_status, certificate,
    # certificate_expires, technologies, security_headers, ports, cves, priority, confidence
    field: str
    before: Any
    after: Any


class AssetDiff(BaseModel):
    type: str
    value: str
    change: Change
    comparable: bool
    reason: NotComparable | None = None
    changes: list[AttributeChange] = Field(default_factory=list)


class FindingDiff(BaseModel):
    """One rule and one kind of change, with the assets it applies to."""

    rule_id: str
    category: str
    severity: Severity
    confidence: Confidence
    title_tr: str
    title_en: str
    change: Change
    comparable: bool
    reason: NotComparable | None = None
    note: FindingNote | None = None
    before_severity: Severity | None = None
    assets: list[AssetRefOut]
    # Resolved because the asset itself is gone, not because it was fixed.
    assets_gone: list[AssetRefOut] = Field(default_factory=list)


class GradeDiff(BaseModel):
    category: str
    before: Grade | None
    after: Grade | None
    before_reason: GradeReason | None
    after_reason: GradeReason | None
    comparable: bool
    reason: NotComparable | None = None


class LimitDiff(BaseModel):
    setting: str  # HTTP_HOST_LIMIT, SUBDOMAIN_MAX, ALLOWED_TIER
    base: int | None
    head: int | None


class CoverageDiff(BaseModel):
    category: str
    base: list[CoverageOut]
    head: list[CoverageOut]


class SourceState(StrEnum):
    DONE = "done"
    PARTIAL = "partial"
    FAILED = "failed"
    SKIPPED = "skipped"  # optional and unavailable (e.g. Subfinder not installed)
    ABSENT = "absent"  # did not exist when the scan ran


class SourceDiff(BaseModel):
    collector: str
    tier: int | None
    category: str
    base: SourceState
    head: SourceState


class ScopeDiff(BaseModel):
    differs: bool
    limits: list[LimitDiff]
    coverage: list[CoverageDiff]
    sources: list[SourceDiff]
    # False when a scan predates recording collector versions (phase 5).
    method_known: bool
    method_changed: list[str]


class RulesetCheck(BaseModel):
    """Whether today's rules give a scan the findings it stored."""

    base_matches_stored: bool
    head_matches_stored: bool


class DiffCounts(BaseModel):
    assets_new: dict[str, int]
    assets_gone: dict[str, int]
    assets_changed: dict[str, int]
    assets_not_comparable: int
    findings_new: SeverityCounts
    findings_resolved: int
    findings_persisting: int
    findings_severity_changed: int
    findings_not_comparable: int
    # Hosts a finding present in both scans now also, or no longer, affects.
    finding_assets_added: int
    finding_assets_removed: int
    grades_changed: int


class DiffSummary(BaseModel):
    text_tr: str
    text_en: str
    counts: DiffCounts


class DiffOut(BaseModel):
    head: InvestigationSummary
    base: InvestigationSummary
    mode: DiffMode
    include_low_confidence: bool
    matching: FindingMatching
    ruleset: RulesetCheck
    summary: DiffSummary
    scope: ScopeDiff
    grades: list[GradeDiff]
    findings: list[FindingDiff]
    assets: list[AssetDiff]
    # Asset changes beyond `asset_limit` are counted in the summary but not listed.
    assets_total: int
    assets_truncated: bool


class HistoryGrade(BaseModel):
    category: str
    grade: Grade | None


class HistoryItem(BaseModel):
    id: uuid.UUID
    status: InvestigationStatus
    created_at: datetime
    finished_at: datetime | None
    allowed_tier: int
    finding_counts: SeverityCounts
    grades: list[HistoryGrade]


class DomainHistory(BaseModel):
    domain: str
    total: int
    limit: int
    offset: int
    items: list[HistoryItem]
