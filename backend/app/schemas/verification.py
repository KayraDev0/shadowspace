import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from app.models.enums import Tier2Outcome, VerificationMethod, VerificationStatus


class VerificationCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    domain: str = Field(max_length=1000)


class VerificationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    domain: str
    method: VerificationMethod
    status: VerificationStatus
    record_name: str
    created_at: datetime
    verified_at: datetime | None
    expires_at: datetime
    last_checked_at: datetime | None
    last_error: str | None
    verified_by: str | None


class VerificationCreated(VerificationOut):
    # Shown once: only its digest is stored, so it cannot be shown again.
    record_value: str
    token: str


class VerificationList(BaseModel):
    items: list[VerificationOut]


class Tier2Estimate(BaseModel):
    """What a Tier 2 scan may do at most, for the confirmation dialog."""

    max_queries: int
    planned_queries: int
    qps: float
    estimated_seconds: int
    time_budget_s: float
    max_permutations: int
    wordlist_name: str
    wordlist_source: str
    wordlist_labels: int
    methods: list[str]


class Tier2Eligibility(BaseModel):
    domain: str
    eligible: bool
    # Message code when not eligible (tier2_not_verified, tier2_expired, ...).
    reason: str | None
    verification: VerificationOut | None
    estimate: Tier2Estimate | None
    # Another Tier 2 scan of the same registrable domain is pending or running.
    busy: bool
    # TIER2_REQUIRE_VERIFICATION; when false Tier 2 runs on any domain at the user's risk.
    verification_required: bool = True
    # A valid verification covers the domain (whether or not one is required).
    verified: bool = False


class Tier2AuditOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    domain: str
    verified_domain: str | None
    verified_at: datetime | None
    verified_by: str | None
    consent_at: datetime
    recheck_at: datetime | None
    recheck_ok: bool | None
    recheck_error: str | None
    outcome: Tier2Outcome
    methods: list[str]
    queries: dict[str, object]
    limits: dict[str, object]
    duration_ms: int | None
    stopped: bool
    finalized_at: datetime | None
