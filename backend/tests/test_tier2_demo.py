"""`make tier2-demo SAVE=1` data, and the live Tier 2 state in the progress stream."""

from datetime import UTC, datetime

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.api.events import _load
from app.core.http import HttpClient
from app.core.tier2 import Tier2Limits
from app.core.validation import DomainValidationError, validate_domain
from app.models import Asset, DomainVerification, Finding, Investigation, Tier2Audit
from app.models.enums import InvestigationStatus, Tier2Outcome
from app.schemas.api import InvestigationProgress
from app.services import investigation_runner, tier2_audit
from app.services.investigation_runner import initial_collector_status
from tests.tier2_demo_save import DEMO_DOMAIN, clean_demo, save_demo
from tests.tier2_fixtures import Tier2Env

Sessions = async_sessionmaker[AsyncSession]
FAST = Tier2Limits(qps=20000.0, max_queries=10_000, time_budget_s=120, max_permutations=500)


async def test_demo_scans_are_marked_and_complete(
    db_sessions: Sessions, http_client: HttpClient
) -> None:
    announced: list[int] = []
    result = await save_demo(
        db_sessions, http_client, FAST, lambda _id, tier: announced.append(tier)
    )
    assert announced == [1, 2]
    # The runner accepts the demo name only while the demo runs.
    with pytest.raises(DomainValidationError):
        investigation_runner.validate_domain(DEMO_DOMAIN)

    async with db_sessions() as session:
        scans = {
            row.id: row
            for row in await session.scalars(select(Investigation).where(Investigation.is_demo))
        }
        assert set(scans) == {result.tier1_id, result.tier2_id}
        assert {row.status for row in scans.values()} == {InvestigationStatus.DONE}
        assert scans[result.tier2_id].allowed_tier == 2
        sources = {
            asset.value: asset.attributes.get("sources", [])
            for asset in await session.scalars(
                select(Asset).where(
                    Asset.investigation_id == result.tier2_id, Asset.type == "subdomain"
                )
            )
        }
        rules = set(
            await session.scalars(
                select(Finding.rule_id).where(Finding.investigation_id == result.tier2_id)
            )
        )
        audit = await tier2_audit.load(session, result.tier2_id)
    assert sources[f"ss-internal-7.{DEMO_DOMAIN}"] == ["axfr"]
    assert "dns_bruteforce" in sources[f"vpn.{DEMO_DOMAIN}"]
    assert sources[f"admin-1.{DEMO_DOMAIN}"] == ["permutation"]
    assert sources[f"vpn-10.{DEMO_DOMAIN}"] == ["permutation"]
    assert "DNS-003" in rules
    assert audit is not None and audit.outcome is Tier2Outcome.COMPLETED

    scans_removed, verifications_removed = await clean_demo(db_sessions)
    assert (scans_removed, verifications_removed) == (2, 1)
    async with db_sessions() as session:
        assert (
            await session.scalars(select(Investigation).where(Investigation.is_demo))
        ).all() == []
        left = select(DomainVerification).where(DomainVerification.domain == DEMO_DOMAIN)
        assert (await session.scalars(left)).all() == []
        # Append-only by design: the audit rows stay.
        kept = select(Tier2Audit).where(Tier2Audit.investigation_id == result.tier2_id)
        assert (await session.scalars(kept)).all() != []


def test_the_demo_name_fails_input_validation() -> None:
    with pytest.raises(DomainValidationError):
        validate_domain(DEMO_DOMAIN)


async def test_the_api_never_writes_demo_scans(tier2_env: Tier2Env) -> None:
    client = tier2_env.client()
    refused = await client.post("/api/investigations", json={"domain": DEMO_DOMAIN})
    assert refused.status_code == 422
    assert refused.json()["detail"]["code"] == "unknown_suffix"
    refused = await client.post("/api/verifications", json={"domain": DEMO_DOMAIN})
    assert refused.status_code == 422

    # The field cannot be sent at all; a normal scan is never a demo.
    smuggled = await client.post(
        "/api/investigations", json={"domain": "example.com", "is_demo": True}
    )
    assert smuggled.status_code == 422
    created = await client.post("/api/investigations", json={"domain": "example.com"})
    detail = (await client.get(f"/api/investigations/{created.json()['id']}")).json()
    assert detail["is_demo"] is False


async def _progress_after_recheck(tier2_env: Tier2Env, tier: int) -> InvestigationProgress:
    """The stream's view right after the runner's start-of-scan re-check, before collecting."""
    runner = tier2_env.runner()
    async with tier2_env.sessions() as session:
        row = Investigation(
            domain="example.com",
            registrable_domain="example.com",
            allowed_tier=tier,
            status=InvestigationStatus.RUNNING,
            collector_status=initial_collector_status(runner.collectors),
        )
        session.add(row)
        await session.flush()
        if tier == 2:
            session.add(tier2_audit.new_record(row.id, "example.com", datetime.now(UTC), {}))
        await session.commit()
    if tier == 2:
        await runner._prepare_tier2(row.id, tier2_env.context(validate_domain("example.com"), 2))
    progress = await _load(tier2_env.sessions, row.id, runner.collectors)
    assert progress is not None and progress.status is InvestigationStatus.RUNNING
    return progress


async def test_progress_says_tier2_was_denied_while_the_scan_runs(tier2_env: Tier2Env) -> None:
    await tier2_env.verified()
    tier2_env.unpublish("example.com")
    progress = await _progress_after_recheck(tier2_env, 2)
    assert progress.tier2 is not None
    assert progress.tier2.outcome is Tier2Outcome.DENIED
    assert progress.tier2.recheck_error == "tier2_recheck_record_not_found"


async def test_progress_of_a_running_tier2_scan_and_of_tier1(tier2_env: Tier2Env) -> None:
    await tier2_env.verified()
    running = await _progress_after_recheck(tier2_env, 2)
    assert running.tier2 is not None and running.tier2.outcome is Tier2Outcome.PENDING
    assert (await _progress_after_recheck(tier2_env, 1)).tier2 is None
