"""TIER2_REQUIRE_VERIFICATION=false (the default): Tier 2 without ownership verification.

Consent, scope, limits, one scan at a time and the audit record still apply.
"""

from datetime import UTC, datetime

import pytest

from app.core.config import Settings
from app.core.tiers import (
    Tier2ScopeError,
    TierNotAllowedError,
    active_scope,
    ensure_active_name_allowed,
    ensure_collector_allowed,
)
from app.core.validation import validate_domain
from app.services.verification import CHALLENGE_LABEL, unverified_grant
from tests.tier2_fixtures import Tier2Env

TIER2_BODY = {"domain": "example.com", "allowed_tier": 2, "tier2_consent": True}


@pytest.fixture
def unverified_env(tier2_env: Tier2Env) -> Tier2Env:
    tier2_env.require_verification = False
    return tier2_env


def test_verification_is_not_required_by_default() -> None:
    assert Settings(_env_file=None).tier2_require_verification is False  # type: ignore[call-arg]


def test_an_unverified_grant_is_scoped_to_the_scanned_name() -> None:
    grant = unverified_grant(validate_domain("app.example.com"), datetime.now(UTC))
    assert not grant.verified
    now = datetime.now(UTC)
    ensure_collector_allowed(2, allowed_tier=2, grant=grant, target="app.example.com", now=now)
    with pytest.raises(TierNotAllowedError, match="outside"):
        ensure_collector_allowed(2, allowed_tier=2, grant=grant, target="example.com", now=now)
    with active_scope(grant):
        ensure_active_name_allowed("x.app.example.com")
        with pytest.raises(Tier2ScopeError):
            ensure_active_name_allowed("x.example.com")


async def test_eligibility_without_the_requirement(unverified_env: Tier2Env) -> None:
    client = unverified_env.client()
    found = (await client.get("/api/verifications/eligibility?domain=example.com")).json()
    assert found["eligible"] is True
    assert found["verification_required"] is False
    assert found["verified"] is False
    assert found["reason"] is None
    assert found["estimate"] is not None


async def test_consent_is_still_required(unverified_env: Tier2Env) -> None:
    client = unverified_env.client()
    body = {**TIER2_BODY, "tier2_consent": False}
    response = await client.post("/api/investigations", json=body)
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "tier2_consent_required"


async def test_tier2_runs_on_an_unverified_domain(unverified_env: Tier2Env) -> None:
    client = unverified_env.client()
    created = await client.post("/api/investigations", json=TIER2_BODY)
    assert created.status_code == 202, created.text
    detail = (await client.get(f"/api/investigations/{created.json()['id']}")).json()

    assert detail["status"] == "done"
    states = {c["name"]: c["status"] for c in detail["collectors"]}
    assert states["dns_bruteforce"] == states["axfr"] == states["permutation"] == "done"
    audit = detail["tier2"]
    assert audit["outcome"] == "completed"
    assert audit["verified_domain"] is None and audit["verified_at"] is None
    assert audit["recheck_ok"] is None
    assert audit["queries"]["verified"] is False
    assert audit["limits"]["tier2_require_verification"] is False
    assert unverified_env.tier2_queries() != []
    # No ownership record was looked for.
    asked = [q[1] for s in (unverified_env.open_ns, unverified_env.closed_ns) for q in s.queries]
    assert not any(name.startswith(CHALLENGE_LABEL) for name in asked)


async def test_still_one_tier2_scan_per_domain_at_a_time(unverified_env: Tier2Env) -> None:
    from sqlalchemy import update

    from app.models import Investigation
    from app.models.enums import InvestigationStatus

    client = unverified_env.client()
    first = await client.post("/api/investigations", json=TIER2_BODY)
    async with unverified_env.sessions() as session:
        await session.execute(
            update(Investigation)
            .where(Investigation.id == first.json()["id"])
            .values(status=InvestigationStatus.RUNNING)
        )
        await session.commit()
    second = await client.post("/api/investigations", json=TIER2_BODY)
    assert second.status_code == 409
    assert second.json()["detail"]["code"] == "tier2_already_running"
