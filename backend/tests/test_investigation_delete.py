"""DELETE /api/investigations/{id}: the scan and its data go, the Tier 2 audit record stays."""

import uuid

from sqlalchemy import func, select

from app.models import Asset, Finding, Investigation, RawEvidence, Relation, Tier2Audit
from app.models.enums import InvestigationStatus
from tests.tier2_fixtures import Sessions, Tier2Env

TIER2_BODY = {"domain": "example.com", "allowed_tier": 2, "tier2_consent": True}
SCAN_DATA = (Asset, Relation, Finding, RawEvidence)


async def _rows(sessions: Sessions, investigation_id: uuid.UUID) -> dict[str, int]:
    async with sessions() as session:
        counts: dict[str, int] = {}
        for model in (*SCAN_DATA, Tier2Audit):
            query = select(func.count()).select_from(model)
            query = query.where(model.investigation_id == investigation_id)
            counts[model.__name__] = await session.scalar(query) or 0
        counts["Investigation"] = (
            await session.scalar(
                select(func.count())
                .select_from(Investigation)
                .where(Investigation.id == investigation_id)
            )
            or 0
        )
    return counts


async def test_delete_removes_the_scan_and_keeps_the_audit(tier2_env: Tier2Env) -> None:
    await tier2_env.verified()
    client = tier2_env.client()
    created = await client.post("/api/investigations", json=TIER2_BODY)
    investigation_id = uuid.UUID(created.json()["id"])
    before = await _rows(tier2_env.sessions, investigation_id)
    assert all(before[model.__name__] > 0 for model in SCAN_DATA), before
    assert before["Tier2Audit"] == 1

    response = await client.delete(f"/api/investigations/{investigation_id}")
    assert response.status_code == 204

    after = await _rows(tier2_env.sessions, investigation_id)
    assert after == {**{name: 0 for name in after}, "Tier2Audit": 1}
    assert (await client.get(f"/api/investigations/{investigation_id}")).status_code == 404
    assert (await client.delete(f"/api/investigations/{investigation_id}")).status_code == 404
    listed = (await client.get("/api/investigations")).json()["items"]
    assert str(investigation_id) not in {item["id"] for item in listed}


async def test_a_running_scan_is_not_deleted(tier2_env: Tier2Env) -> None:
    client = tier2_env.client()
    for status in (InvestigationStatus.PENDING, InvestigationStatus.RUNNING):
        async with tier2_env.sessions() as session:
            row = Investigation(
                domain="example.com", registrable_domain="example.com", status=status
            )
            session.add(row)
            await session.commit()
        response = await client.delete(f"/api/investigations/{row.id}")
        assert response.status_code == 409
        assert response.json()["detail"]["code"] == "investigation_running"
        assert (await _rows(tier2_env.sessions, row.id))["Investigation"] == 1


async def test_demo_and_stopped_scans_can_be_deleted(tier2_env: Tier2Env) -> None:
    client = tier2_env.client()
    for values in (
        {"is_demo": True, "status": InvestigationStatus.DONE},
        {"status": InvestigationStatus.STOPPED},
        {"status": InvestigationStatus.FAILED},
    ):
        async with tier2_env.sessions() as session:
            row = Investigation(domain="example.com", registrable_domain="example.com", **values)
            session.add(row)
            await session.commit()
        assert (await client.delete(f"/api/investigations/{row.id}")).status_code == 204


async def test_unknown_scan(tier2_env: Tier2Env) -> None:
    client = tier2_env.client()
    assert (await client.delete(f"/api/investigations/{uuid.uuid4()}")).status_code == 404
