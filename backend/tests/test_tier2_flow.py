"""Verification flow and whole Tier 2 scans against the local fake DNS servers."""

import asyncio
import hashlib
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import delete, select, update
from sqlalchemy.exc import DBAPIError

from app.collectors.base import BaseCollector, CollectorResult, InvestigationContext
from app.models import Asset, DomainVerification, Finding, Investigation, Tier2Audit
from app.models.enums import InvestigationStatus
from app.services import tier2_audit, verification
from app.services.investigation_runner import initial_collector_status
from tests.tier2_fixtures import Tier2Env, default_collectors

TIER2_BODY = {"domain": "example.com", "allowed_tier": 2, "tier2_consent": True}


async def test_verification_flow(tier2_env: Tier2Env) -> None:
    client = tier2_env.client()
    created = await client.post("/api/verifications", json={"domain": "Example.COM."})
    assert created.status_code == 201, created.text
    body = created.json()
    token = body["token"]
    assert len(token) >= 43  # 32 random bytes
    assert body["record_name"] == "_shadowspace-challenge.example.com"
    assert body["record_value"] == f"shadowspace-verify={token}"
    assert body["status"] == "pending"
    expires = datetime.fromisoformat(body["expires_at"]) - datetime.now(UTC)
    assert timedelta(days=6, hours=23) < expires <= timedelta(days=7)

    # Only the digest is stored, and the token is never shown again.
    async with tier2_env.sessions() as session:
        row = await session.scalar(select(DomainVerification))
        assert row is not None
        assert row.token_hash == hashlib.sha256(token.encode()).hexdigest()
        assert token not in str({c.name: getattr(row, c.name) for c in row.__table__.columns})
    status = (await client.get("/api/verifications/example.com")).json()
    assert "token" not in status and "record_value" not in status

    missing = (await client.post("/api/verifications/example.com/verify")).json()
    assert (missing["status"], missing["last_error"]) == ("pending", "record_not_found")

    tier2_env.publish("example.com", token)
    verified = (await client.post("/api/verifications/example.com/verify")).json()
    assert verified["status"] == "verified"
    assert verified["verified_by"] == tier2_env.open_ns.nameserver.label
    assert verified["last_error"] is None
    valid = datetime.fromisoformat(verified["expires_at"]) - datetime.now(UTC)
    assert timedelta(days=29, hours=23) < valid <= timedelta(days=30)
    # Asked straight at the zone's nameserver, without recursion.
    assert ("udp", "_shadowspace-challenge.example.com", "TXT") in tier2_env.open_ns.queries

    eligible = (await client.get("/api/verifications/eligibility?domain=a.example.com")).json()
    assert eligible["eligible"] is True
    assert eligible["estimate"]["qps"] == 20
    assert eligible["estimate"]["planned_queries"] <= eligible["estimate"]["max_queries"]

    revoked = (await client.post("/api/verifications/example.com/revoke")).json()
    assert revoked["status"] == "revoked"
    again = (await client.post("/api/verifications/example.com/verify")).json()
    assert again["detail"]["code"] == "verification_revoked"
    listing = (await client.get("/api/verifications")).json()["items"]
    assert [item["domain"] for item in listing] == ["example.com"]


async def test_wrong_token_does_not_verify(tier2_env: Tier2Env) -> None:
    client = tier2_env.client()
    await client.post("/api/verifications", json={"domain": "example.com"})
    tier2_env.publish("example.com", "not-the-token")
    result = (await client.post("/api/verifications/example.com/verify")).json()
    assert result["status"] == "pending"


def test_token_comparison_is_constant_time(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, str]] = []

    def spy(a: str, b: str) -> bool:
        calls.append((a, b))
        return a == b

    monkeypatch.setattr(verification.hmac, "compare_digest", spy)
    digest = verification.hash_token("secret")
    values = ["v=spf1 -all", "shadowspace-verify=other", "shadowspace-verify=secret"]
    assert verification.matches(values, digest) is True
    # Every candidate is compared, as digests, by hmac.compare_digest.
    assert len(calls) == 2
    assert all(b == digest for _, b in calls)


async def test_pending_token_expires(tier2_env: Tier2Env) -> None:
    client = tier2_env.client()
    await client.post("/api/verifications", json={"domain": "example.com"})
    async with tier2_env.sessions() as session:
        await session.execute(
            update(DomainVerification).values(expires_at=datetime.now(UTC) - timedelta(seconds=1))
        )
        await session.commit()
    assert (await client.get("/api/verifications/example.com")).json()["status"] == "expired"
    verify = await client.post("/api/verifications/example.com/verify")
    assert verify.status_code == 409
    assert verify.json()["detail"]["code"] == "verification_expired"


async def test_invalid_domains_cannot_be_verified(tier2_env: Tier2Env) -> None:
    client = tier2_env.client()
    for domain in ("127.0.0.1", "localhost", "a.internal", "printer.local"):
        response = await client.post("/api/verifications", json={"domain": domain})
        assert response.status_code == 422, domain


async def _tier2_scan(tier2_env: Tier2Env) -> dict[str, Any]:
    await tier2_env.verified()
    client = tier2_env.client()
    created = await client.post("/api/investigations", json=TIER2_BODY)
    assert created.status_code == 202, created.text
    detail = (await client.get(f"/api/investigations/{created.json()['id']}")).json()
    return dict(detail)


async def test_whole_tier2_scan(tier2_env: Tier2Env) -> None:
    detail = await _tier2_scan(tier2_env)
    assert detail["status"] == "done"
    assert detail["allowed_tier"] == 2
    states = {c["name"]: c["status"] for c in detail["collectors"]}
    assert states == {name: "done" for name in states}

    async with tier2_env.sessions() as session:
        assets = {
            a.value: a.attributes
            for a in await session.scalars(
                select(Asset).where(Asset.investigation_id == uuid.UUID(detail["id"]))
            )
        }
        rules = set(await session.scalars(select(Finding.rule_id)))
    # Found by brute-force and a zone transfer; verified by the Tier 1 step. Permutations
    # skip names already found (the open zone transfer lists them all here).
    assert "dns_bruteforce" in assets["vpn.example.com"]["sources"]
    assert assets["ss-internal-7.example.com"]["sources"] == ["axfr"]
    assert assets["vpn.example.com"]["status"] == "resolved"
    assert "DNS-003" in rules
    assert tier2_env.tier2_queries() != []

    audit = detail["tier2"]
    assert audit["outcome"] == "completed"
    assert audit["recheck_ok"] is True
    assert audit["verified_domain"] == "example.com"
    assert audit["verified_by"] == tier2_env.open_ns.nameserver.label
    assert set(audit["methods"]) == {"dns_bruteforce", "axfr", "permutation"}
    queries = audit["queries"]
    assert queries["total"] == queries["bruteforce"] + queries["permutation"] + queries["axfr"]
    assert queries["axfr"] == 2  # one attempt per nameserver
    assert queries["permutation"] > 0
    assert audit["limits"]["tier2_max_queries"] == 10_000
    assert audit["stopped"] is False
    assert audit["finalized_at"] is not None

    report = (await tier2_env.clients[0].get(f"/api/investigations/{detail['id']}/report")).json()
    assert "aktif keşif (Tier 2)" in report["executive"]["sentences_tr"][0]
    assert "active discovery (Tier 2)" in report["executive"]["sentences_en"][0]
    methodology = report["scope"]["tier2"]
    assert methodology["consent_at"] and methodology["verified_at"]
    assert methodology["queries"]["total"] == queries["total"]
    assert {s["collector"] for s in report["sources"]} >= {"dns_bruteforce", "axfr"}

    # What the subdomain table and the graph read: the Tier 2 source of every name.
    client = tier2_env.clients[0]
    listed = (
        await client.get(f"/api/investigations/{detail['id']}/assets?type=subdomain&limit=500")
    ).json()["items"]
    sources = {item["value"]: item["attributes"]["sources"] for item in listed}
    assert sources["ss-internal-7.example.com"] == ["axfr"]
    assert "dns_bruteforce" in sources["vpn.example.com"]
    graph = (await client.get(f"/api/investigations/{detail['id']}/graph")).json()
    badges = {node["label"]: node["badges"] for node in graph["nodes"]}
    assert badges["ss-internal-7.example.com"] == ["axfr"]
    assert "dns_bruteforce" in badges["vpn.example.com"]


async def test_only_one_tier2_scan_per_domain_at_a_time(tier2_env: Tier2Env) -> None:
    await tier2_env.verified()
    async with tier2_env.sessions() as session:
        session.add(
            Investigation(
                domain="www.example.com",
                registrable_domain="example.com",
                allowed_tier=2,
                collector_status={},
            )
        )
        await session.commit()
    client = tier2_env.client()
    response = await client.post("/api/investigations", json=TIER2_BODY)
    assert response.status_code == 409
    assert response.json()["detail"]["code"] == "tier2_already_running"
    eligibility = (await client.get("/api/verifications/eligibility?domain=example.com")).json()
    assert eligibility["busy"] is True
    # Tier 1 scans are not affected.
    tier1 = await client.post("/api/investigations", json={"domain": "example.com"})
    assert tier1.status_code == 202


async def test_audit_record_cannot_change_once_finalized(tier2_env: Tier2Env) -> None:
    detail = await _tier2_scan(tier2_env)
    investigation_id = uuid.UUID(detail["id"])
    for statement in (
        update(Tier2Audit)
        .where(Tier2Audit.investigation_id == investigation_id)
        .values(stopped=True),
        delete(Tier2Audit).where(Tier2Audit.investigation_id == investigation_id),
    ):
        async with tier2_env.sessions() as session:
            with pytest.raises(DBAPIError, match="tier2"):
                await session.execute(statement)
            await session.rollback()


class _Blocker(BaseCollector):
    """A Tier 1 step that only ends when it is cancelled."""

    name = "blocker"
    tier = 1
    namespace = "blocker"
    consumes_discoveries = True

    def __init__(self) -> None:
        self.started = asyncio.Event()

    async def collect(self, ctx: InvestigationContext) -> CollectorResult:
        self.started.set()
        await asyncio.Event().wait()
        return CollectorResult()


class _Signal:
    def __init__(self, ready: asyncio.Event) -> None:
        self.ready = ready

    async def requested(self, investigation_id: uuid.UUID) -> bool:
        return self.ready.is_set()


async def test_stop_keeps_what_was_collected(tier2_env: Tier2Env) -> None:
    await tier2_env.verified()
    blocker = _Blocker()
    runner = tier2_env.runner(
        [*default_collectors(), blocker], stop_signal=_Signal(blocker.started)
    )
    async with tier2_env.sessions() as session:
        row = Investigation(
            domain="example.com",
            registrable_domain="example.com",
            allowed_tier=2,
            collector_status=initial_collector_status(runner.collectors),
        )
        session.add(row)
        await session.flush()
        session.add(tier2_audit.new_record(row.id, "example.com", datetime.now(UTC), {}))
        await session.commit()
    await asyncio.wait_for(runner.run(row.id), timeout=60)

    async with tier2_env.sessions() as session:
        stored = await session.get(Investigation, row.id)
        assert stored is not None
        await session.refresh(stored)
        assert stored.status is InvestigationStatus.STOPPED
        assert stored.collector_status["blocker"]["warnings"] == ["stopped_by_user"]
        names = set(
            await session.scalars(select(Asset.value).where(Asset.investigation_id == row.id))
        )
        audit = await session.scalar(
            select(Tier2Audit).where(Tier2Audit.investigation_id == row.id)
        )
    # The Tier 2 names found before the stop are kept.
    assert "vpn.example.com" in names
    assert audit is not None
    assert (audit.outcome.value, audit.stopped) == ("stopped", True)
    assert audit.finalized_at is not None


async def test_stop_endpoint(tier2_env: Tier2Env) -> None:
    client = tier2_env.client()
    async with tier2_env.sessions() as session:
        pending = Investigation(
            domain="example.com", registrable_domain="example.com", collector_status={}
        )
        running = Investigation(
            domain="www.example.com",
            registrable_domain="example.com",
            collector_status={},
            status=InvestigationStatus.RUNNING,
        )
        done = Investigation(
            domain="mail.example.com",
            registrable_domain="example.com",
            collector_status={},
            status=InvestigationStatus.DONE,
        )
        session.add_all([pending, running, done])
        await session.commit()
    first = await client.post(f"/api/investigations/{pending.id}/stop")
    assert (first.status_code, first.json()["status"]) == (202, "stopped")
    second = await client.post(f"/api/investigations/{running.id}/stop")
    assert (second.status_code, second.json()["status"]) == (202, "running")
    queue = client._transport.app.state.queue  # type: ignore[attr-defined]
    assert queue.stops == [running.id]
    assert (await client.post(f"/api/investigations/{done.id}/stop")).status_code == 409


async def test_diff_marks_tier2_names_as_a_scope_difference(tier2_env: Tier2Env) -> None:
    await tier2_env.verified()
    client = tier2_env.client()
    tier1 = await client.post("/api/investigations", json={"domain": "example.com"})
    assert tier1.status_code == 202
    tier2 = await client.post("/api/investigations", json=TIER2_BODY)
    assert tier2.status_code == 202, tier2.text
    diff = (
        await client.get(
            f"/api/investigations/{tier2.json()['id']}/diff",
            params={"base": tier1.json()["id"], "include_low": "true"},
        )
    ).json()
    assert {"setting": "ALLOWED_TIER", "base": 1, "head": 2} in diff["scope"]["limits"]
    assert diff["scope"]["differs"] is True
    assets = {(a["value"], a["change"]): a for a in diff["assets"]}
    vpn = assets[("vpn.example.com", "new")]
    assert (vpn["comparable"], vpn["reason"]) == (False, "tier_changed")
    findings = {f["rule_id"]: f for f in diff["findings"]}
    assert findings["DNS-003"]["reason"] == "tier_changed"
