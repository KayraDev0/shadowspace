import uuid
from datetime import datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Enum,
    ForeignKey,
    Index,
    Integer,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
    false,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base
from app.models.enums import (
    Confidence,
    InvestigationStatus,
    Severity,
    Tier2Outcome,
    VerificationMethod,
    VerificationStatus,
)


def _enum(enum_type: type[StrEnum], name: str) -> Enum:
    return Enum(
        enum_type,
        name=name,
        native_enum=False,
        create_constraint=True,
        length=16,
        values_callable=lambda members: [member.value for member in members],
    )


def _uuid_pk() -> Mapped[uuid.UUID]:
    return mapped_column(primary_key=True, default=uuid.uuid4)


def _investigation_fk() -> Mapped[uuid.UUID]:
    return mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), index=True)


class Investigation(Base):
    __tablename__ = "investigations"
    __table_args__ = (
        CheckConstraint("progress BETWEEN 0 AND 100", name="progress_range"),
        CheckConstraint("allowed_tier BETWEEN 0 AND 2", name="allowed_tier_range"),
        # At most one Tier 2 scan per registrable domain at a time, enforced by the database.
        Index(
            "uq_investigations_active_tier2",
            "registrable_domain",
            unique=True,
            postgresql_where=text("allowed_tier = 2 AND status IN ('pending', 'running')"),
        ),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    domain: Mapped[str] = mapped_column(String(253), index=True)
    registrable_domain: Mapped[str] = mapped_column(String(253))
    allowed_tier: Mapped[int] = mapped_column(SmallInteger, default=1)
    status: Mapped[InvestigationStatus] = mapped_column(
        _enum(InvestigationStatus, "status"), default=InvestigationStatus.PENDING
    )
    progress: Mapped[int] = mapped_column(SmallInteger, default=0)
    collector_status: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), index=True
    )
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Written only by `make tier2-demo SAVE=1` against local fake nameservers; the API never
    # sets it, and the names it uses (`.test`) fail input validation.
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())


class Asset(Base):
    __tablename__ = "assets"
    __table_args__ = (
        UniqueConstraint("investigation_id", "type", "value"),
        Index(None, "investigation_id", "type"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    investigation_id: Mapped[uuid.UUID] = _investigation_fk()
    type: Mapped[str] = mapped_column(String(32))
    value: Mapped[str] = mapped_column(Text)
    attributes: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)


class Relation(Base):
    __tablename__ = "relations"
    __table_args__ = (
        UniqueConstraint(
            "investigation_id",
            "source_asset_id",
            "target_asset_id",
            "type",
            name="uq_relations_edge",
        ),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    investigation_id: Mapped[uuid.UUID] = _investigation_fk()
    source_asset_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"))
    target_asset_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"))
    type: Mapped[str] = mapped_column(String(32))


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (Index(None, "investigation_id", "severity"),)

    id: Mapped[uuid.UUID] = _uuid_pk()
    investigation_id: Mapped[uuid.UUID] = _investigation_fk()
    asset_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"))
    rule_id: Mapped[str] = mapped_column(String(32))
    category: Mapped[str] = mapped_column(String(32))
    severity: Mapped[Severity] = mapped_column(_enum(Severity, "severity"))
    confidence: Mapped[Confidence] = mapped_column(_enum(Confidence, "confidence"))
    title_tr: Mapped[str] = mapped_column(Text)
    title_en: Mapped[str] = mapped_column(Text)
    evidence: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    explanation_tr: Mapped[str] = mapped_column(Text)
    explanation_en: Mapped[str] = mapped_column(Text)
    remediation_tr: Mapped[str] = mapped_column(Text)
    remediation_en: Mapped[str] = mapped_column(Text)


class RawEvidence(Base):
    __tablename__ = "raw_evidence"

    id: Mapped[uuid.UUID] = _uuid_pk()
    investigation_id: Mapped[uuid.UUID] = _investigation_fk()
    collector: Mapped[str] = mapped_column(String(64))
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    duration_ms: Mapped[int] = mapped_column(Integer)
    collected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class DomainVerification(Base):
    """Proof that whoever runs Tier 2 scans controls a domain (DNS TXT challenge).

    Only the SHA-256 digest of the token is stored; the token itself is shown once.
    """

    __tablename__ = "domain_verifications"

    id: Mapped[uuid.UUID] = _uuid_pk()
    domain: Mapped[str] = mapped_column(String(253), unique=True)
    token_hash: Mapped[str] = mapped_column(String(64))
    method: Mapped[VerificationMethod] = mapped_column(
        _enum(VerificationMethod, "method"), default=VerificationMethod.DNS_TXT
    )
    status: Mapped[VerificationStatus] = mapped_column(
        _enum(VerificationStatus, "verification_status"), default=VerificationStatus.PENDING
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Pending: when the token runs out. Verified: when the verification does.
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # A message code (`core.messages`) of the last failed check.
    last_error: Mapped[str | None] = mapped_column(Text)
    # "<nameserver name> (<address>)" that answered the successful check.
    verified_by: Mapped[str | None] = mapped_column(String(300))


class Tier2Audit(Base):
    """Audit record of one Tier 2 scan. Append-only: there is no API to change or delete
    it, and once `finalized_at` is set a database trigger refuses any further change."""

    __tablename__ = "tier2_audits"

    id: Mapped[uuid.UUID] = _uuid_pk()
    # No foreign key: the record must outlive the investigation it describes.
    investigation_id: Mapped[uuid.UUID] = mapped_column(unique=True)
    domain: Mapped[str] = mapped_column(String(253), index=True)
    verification_id: Mapped[uuid.UUID | None] = mapped_column()
    verified_domain: Mapped[str | None] = mapped_column(String(253))
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    verified_by: Mapped[str | None] = mapped_column(String(300))
    consent_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    # The re-check of the TXT record right before the Tier 2 collectors ran.
    recheck_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    recheck_ok: Mapped[bool | None] = mapped_column(Boolean)
    recheck_error: Mapped[str | None] = mapped_column(Text)
    outcome: Mapped[Tier2Outcome] = mapped_column(
        _enum(Tier2Outcome, "outcome"), default=Tier2Outcome.PENDING
    )
    methods: Mapped[list[str]] = mapped_column(JSONB, default=list)
    # Queries per method, plus the limits they ran under.
    queries: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    limits: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    duration_ms: Mapped[int | None] = mapped_column(Integer)
    stopped: Mapped[bool] = mapped_column(Boolean, default=False)
    finalized_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
