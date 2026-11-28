"""`GET /investigations/{id}/report`: everything the printable report shows, in one reply.

Cookie values and raw upstream replies never appear here; evidence is shortened.
"""

from datetime import datetime

from pydantic import BaseModel, Field

from app.models.enums import Confidence, Severity
from app.schemas.api import CategoryGradeOut, InvestigationSummary, SeverityCounts
from app.schemas.diff import AssetDiff, DiffSummary, FindingDiff, SourceState
from app.schemas.verification import Tier2AuditOut


class AssetRef(BaseModel):
    type: str
    value: str


class EvidenceItem(BaseModel):
    key: str
    # Rendered short: lists cut to a few entries, long strings cut.
    value: str


class ReportFinding(BaseModel):
    """One rule with every asset it affects."""

    rule_id: str
    category: str
    severity: Severity
    confidence: Confidence
    title_tr: str
    title_en: str
    why_it_matters_tr: str
    why_it_matters_en: str
    remediation_tr: str
    remediation_en: str
    references: list[str]
    affected: list[AssetRef]
    evidence: list[EvidenceItem]
    # Older scan: affected assets placed by the names in the evidence.
    matched_by_name: bool


class ExecutiveSummary(BaseModel):
    # 3-4 plain sentences, built from templates and the rules' own texts.
    sentences_tr: list[str]
    sentences_en: list[str]
    top_rule_ids: list[str]


class ReportLimit(BaseModel):
    setting: str
    value: int | None


class ReportScope(BaseModel):
    allowed_tier: int
    limits: list[ReportLimit]
    # Only for scans that asked for Tier 2 (methodology: methods, queries, verification).
    tier2: Tier2AuditOut | None = None


class ReportChanges(BaseModel):
    base: InvestigationSummary
    summary: DiffSummary
    scope_differs: bool
    method_known: bool
    findings: list[FindingDiff]
    assets: list[AssetDiff]


class SubdomainRow(BaseModel):
    name: str
    confidence: Confidence
    status: str | None
    addresses: list[str]
    http_status: int | None


class CertificateRow(BaseModel):
    sha256: str
    subject_cn: str | None
    issuer: str | None
    not_after: str | None
    hosts: list[str]


class PortRow(BaseModel):
    ip: str
    ports: list[int]
    cve_count: int
    hosts: list[str]


class TechnologyRow(BaseModel):
    name: str
    version: str | None
    category: str | None
    hosts: list[str]


class EmailRecords(BaseModel):
    mx: list[str]
    null_mx: bool | None
    spf: list[str]
    dmarc: list[str]
    dmarc_policy: str | None
    dkim_selectors: list[str]
    dkim_checked: int
    mta_sts: bool | None
    tls_rpt: bool | None


class Appendix(BaseModel):
    subdomains: list[SubdomainRow]
    subdomains_total: int
    subdomains_truncated: bool
    # Low-confidence (archive) names, left out of the list.
    subdomains_low_confidence: int
    certificates: list[CertificateRow]
    ports: list[PortRow]
    technologies: list[TechnologyRow]
    email: EmailRecords | None


class SourceRow(BaseModel):
    collector: str
    tier: int | None
    category: str
    state: SourceState
    warnings: list[str] = Field(default_factory=list)


class ReportOut(BaseModel):
    investigation: InvestigationSummary
    version: str
    generated_at: datetime
    finding_counts: SeverityCounts
    scope: ReportScope
    grades: list[CategoryGradeOut]
    executive: ExecutiveSummary
    changes: ReportChanges | None
    findings: list[ReportFinding]
    appendix: Appendix
    sources: list[SourceRow]
