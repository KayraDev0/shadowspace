"""tier 2: domain verification, audit records, stopped scans

Revision ID: 0002
Revises: 0001
Create Date: 2026-11-28 15:00:00

"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0002"
down_revision: str | Sequence[str] | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_STATUSES_OLD = "'pending', 'running', 'done', 'failed'"
_STATUSES_NEW = "'pending', 'running', 'done', 'failed', 'stopped'"

_GUARD = """
CREATE FUNCTION tier2_audit_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' OR TG_OP = 'TRUNCATE' THEN
        RAISE EXCEPTION 'tier2_audits is append-only';
    END IF;
    IF OLD.finalized_at IS NOT NULL THEN
        RAISE EXCEPTION 'tier2 audit record % is finalized', OLD.id;
    END IF;
    IF NEW.id <> OLD.id
        OR NEW.investigation_id <> OLD.investigation_id
        OR NEW.domain <> OLD.domain
        OR NEW.consent_at <> OLD.consent_at
        OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'tier2 audit record % : identity columns cannot change', OLD.id;
    END IF;
    RETURN NEW;
END
$$;
"""


def upgrade() -> None:
    # The old table was never written to (no service or API used it).
    op.drop_index("ix_domain_verifications_domain", table_name="domain_verifications")
    op.drop_table("domain_verifications")
    op.create_table(
        "domain_verifications",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("domain", sa.String(length=253), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column(
            "method",
            sa.Enum("dns_txt", name="method", native_enum=False, create_constraint=True, length=16),
            nullable=False,
        ),
        sa.Column(
            "status",
            sa.Enum(
                "pending",
                "verified",
                "expired",
                "revoked",
                name="verification_status",
                native_enum=False,
                create_constraint=True,
                length=16,
            ),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_checked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("verified_by", sa.String(length=300), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_domain_verifications")),
        sa.UniqueConstraint("domain", name=op.f("uq_domain_verifications_domain")),
    )

    op.create_table(
        "tier2_audits",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("investigation_id", sa.Uuid(), nullable=False),
        sa.Column("domain", sa.String(length=253), nullable=False),
        sa.Column("verification_id", sa.Uuid(), nullable=True),
        sa.Column("verified_domain", sa.String(length=253), nullable=True),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("verified_by", sa.String(length=300), nullable=True),
        sa.Column("consent_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("recheck_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("recheck_ok", sa.Boolean(), nullable=True),
        sa.Column("recheck_error", sa.Text(), nullable=True),
        sa.Column(
            "outcome",
            sa.Enum(
                "pending",
                "completed",
                "stopped",
                "denied",
                "failed",
                name="outcome",
                native_enum=False,
                create_constraint=True,
                length=16,
            ),
            nullable=False,
        ),
        sa.Column("methods", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("queries", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("limits", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("duration_ms", sa.Integer(), nullable=True),
        sa.Column("stopped", sa.Boolean(), nullable=False),
        sa.Column("finalized_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_tier2_audits")),
        sa.UniqueConstraint("investigation_id", name=op.f("uq_tier2_audits_investigation_id")),
    )
    op.create_index(op.f("ix_tier2_audits_domain"), "tier2_audits", ["domain"], unique=False)
    op.execute(_GUARD)
    op.execute(
        "CREATE TRIGGER tier2_audits_append_only BEFORE UPDATE OR DELETE ON tier2_audits "
        "FOR EACH ROW EXECUTE FUNCTION tier2_audit_guard()"
    )
    op.execute(
        "CREATE TRIGGER tier2_audits_no_truncate BEFORE TRUNCATE ON tier2_audits "
        "FOR EACH STATEMENT EXECUTE FUNCTION tier2_audit_guard()"
    )

    op.drop_constraint(op.f("ck_investigations_status"), "investigations", type_="check")
    op.create_check_constraint(
        op.f("ck_investigations_status"), "investigations", f"status IN ({_STATUSES_NEW})"
    )
    op.create_check_constraint(
        op.f("ck_investigations_allowed_tier_range"),
        "investigations",
        "allowed_tier BETWEEN 0 AND 2",
    )
    op.create_index(
        "uq_investigations_active_tier2",
        "investigations",
        ["registrable_domain"],
        unique=True,
        postgresql_where=sa.text("allowed_tier = 2 AND status IN ('pending', 'running')"),
    )


def downgrade() -> None:
    op.drop_index("uq_investigations_active_tier2", table_name="investigations")
    op.drop_constraint(
        op.f("ck_investigations_allowed_tier_range"), "investigations", type_="check"
    )
    op.execute("UPDATE investigations SET status = 'done' WHERE status = 'stopped'")
    op.drop_constraint(op.f("ck_investigations_status"), "investigations", type_="check")
    op.create_check_constraint(
        op.f("ck_investigations_status"), "investigations", f"status IN ({_STATUSES_OLD})"
    )
    # Audit records are never dropped silently: export them first.
    op.execute(
        "DO $$ BEGIN IF EXISTS (SELECT 1 FROM tier2_audits) THEN RAISE EXCEPTION "
        "'tier2_audits has records; export them before downgrading'; END IF; END $$"
    )
    op.execute("DROP TRIGGER tier2_audits_no_truncate ON tier2_audits")
    op.execute("DROP TRIGGER tier2_audits_append_only ON tier2_audits")
    op.drop_index(op.f("ix_tier2_audits_domain"), table_name="tier2_audits")
    op.drop_table("tier2_audits")
    op.execute("DROP FUNCTION tier2_audit_guard()")
    op.drop_table("domain_verifications")
    op.create_table(
        "domain_verifications",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("domain", sa.String(length=253), nullable=False),
        sa.Column("token", sa.String(length=128), nullable=False),
        sa.Column("method", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_domain_verifications")),
    )
    op.create_index(
        op.f("ix_domain_verifications_domain"), "domain_verifications", ["domain"], unique=False
    )
