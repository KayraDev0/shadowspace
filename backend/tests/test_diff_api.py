"""Diff, history and report endpoints against the database (offline example.com scans)."""

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import respx
from sqlalchemy import insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.models import Asset, Finding, Investigation, RawEvidence
from app.models.enums import Confidence, InvestigationStatus, Severity
from tests.test_investigations import ClientFactory, api, investigate

__all__ = ["api"]  # the imported fixture


async def test_rescan_without_changes(api: ClientFactory, rdap_routes: respx.MockRouter) -> None:
    client = api()
    first = await investigate(client, "example.com")
    missing = await client.get(f"/api/investigations/{first['id']}/diff")
    assert (missing.status_code, missing.json()["detail"]) == (404, "no_previous_scan")

    second = await investigate(client, "example.com")
    response = await client.get(f"/api/investigations/{second['id']}/diff")
    assert response.status_code == 200, response.text
    diff = response.json()
    assert diff["base"]["id"] == first["id"]
    assert diff["mode"] == "current_rules"
    assert diff["summary"]["text_tr"] == "Karşılaştırılabilen verilerde değişiklik yok."
    assert diff["scope"]["method_known"] is True
    assert diff["scope"]["differs"] is False
    assert diff["ruleset"] == {"base_matches_stored": True, "head_matches_stored": True}
    assert all(f["change"] == "persisting" for f in diff["findings"])
    assert diff["assets"] == []

    stored = await client.get(f"/api/investigations/{second['id']}/diff", params={"mode": "stored"})
    assert stored.json()["matching"] in {"stored_ids", "rules"}

    history = (await client.get("/api/domains/Example.COM/history")).json()
    assert history["total"] == 2
    assert [item["id"] for item in history["items"]] == [second["id"], first["id"]]
    grades = {g["category"]: g["grade"] for g in history["items"][0]["grades"]}
    assert grades["email"] == "A"

    report = await client.get(f"/api/investigations/{second['id']}/report")
    assert report.status_code == 200, report.text
    body = report.json()
    assert body["changes"]["base"]["id"] == first["id"]
    assert body["investigation"]["domain"] == "example.com"
    assert {s["collector"] for s in body["sources"]} >= {"rdap", "dns", "email", "crtsh"}
    assert '"response"' not in report.text


async def test_diff_rejects_a_wrong_base(
    api: ClientFactory,
    rdap_routes: respx.MockRouter,
    db_sessions: async_sessionmaker[AsyncSession],
) -> None:
    client = api()
    scan = await investigate(client, "example.com")
    other = await store(db_sessions, "example.org", [], [])
    url = f"/api/investigations/{scan['id']}/diff"

    for base, code, detail in (
        (scan["id"], 400, "base_is_same_scan"),
        (str(other), 400, "base_other_domain"),
        (str(uuid.uuid4()), 404, "base_not_found"),
    ):
        response = await client.get(url, params={"base": base})
        assert (response.status_code, response.json()["detail"]) == (code, detail)


def asset(investigation_id: uuid.UUID, kind: str, value: str, **attrs: Any) -> dict[str, Any]:
    return {
        "id": uuid.uuid4(),
        "investigation_id": investigation_id,
        "type": kind,
        "value": value,
        "attributes": attrs,
    }


def finding(
    investigation_id: uuid.UUID, root: uuid.UUID, evidence: dict[str, Any]
) -> dict[str, Any]:
    return {
        "investigation_id": investigation_id,
        "asset_id": root,
        "rule_id": "WEB-003",
        "category": "web",
        "severity": Severity.LOW,
        "confidence": Confidence.HIGH,
        "title_tr": "t",
        "title_en": "t",
        "evidence": evidence,
        "explanation_tr": "t",
        "explanation_en": "t",
        "remediation_tr": "t",
        "remediation_en": "t",
    }


async def store(
    sessions: async_sessionmaker[AsyncSession],
    domain: str,
    hosts: list[str],
    csp: list[str],
    *,
    legacy: bool = False,
    age_days: int = 0,
) -> uuid.UUID:
    """A finished scan with a web step: `csp` lacks a Content-Security-Policy."""
    investigation_id = uuid.uuid4()
    root = asset(investigation_id, "domain", domain)
    rows = [root, *(asset(investigation_id, "subdomain", h, status="resolved") for h in hosts)]
    ids = {row["value"]: row["id"] for row in rows}
    web = {
        "checked": len(hosts),
        "hosts": [{"host": h, "security_headers": {}} for h in hosts],
        "missing_csp": {"count": len(csp), "names": [{"host": h} for h in csp]},
    }
    evidence: dict[str, Any] = {"web.missing_csp.names": [{"host": h} for h in csp]}
    if not legacy:
        evidence["affected_asset_ids"] = [str(ids[h]) for h in csp]
    created = datetime.now(UTC) - timedelta(days=age_days)
    async with sessions() as session:
        session.add(
            Investigation(
                id=investigation_id,
                domain=domain,
                registrable_domain=domain,
                status=InvestigationStatus.DONE,
                progress=100,
                created_at=created,
                collector_status={
                    "http": {"status": "done", "tier": 1, "errors": [], "warnings": []}
                },
            )
        )
        await session.flush()
        await session.execute(insert(Asset), rows)
        await session.execute(
            insert(RawEvidence),
            [
                {
                    "investigation_id": investigation_id,
                    "collector": "http",
                    "payload": web,
                    "duration_ms": 1,
                }
            ],
        )
        if csp:
            await session.execute(
                insert(Finding), [finding(investigation_id, root["id"], evidence)]
            )
        await session.commit()
    return investigation_id


async def test_older_findings_are_matched_by_name(
    api: ClientFactory, db_sessions: async_sessionmaker[AsyncSession]
) -> None:
    hosts = ["a.example.net", "b.example.net"]
    base = await store(db_sessions, "example.net", hosts, hosts, legacy=True, age_days=2)
    head = await store(db_sessions, "example.net", hosts, hosts[:1])
    client = api()

    response = await client.get(
        f"/api/investigations/{head}/diff", params={"mode": "stored", "base": str(base)}
    )
    assert response.status_code == 200, response.text
    diff = response.json()
    assert diff["matching"] == "mixed"
    changes = {(f["change"], tuple(a["value"] for a in f["assets"])) for f in diff["findings"]}
    assert changes == {("persisting", ("a.example.net",)), ("resolved", ("b.example.net",))}
    assert diff["summary"]["counts"]["finding_assets_removed"] == 1

    # By default: the previous scan of the domain, judged by today's rules.
    default = (await client.get(f"/api/investigations/{head}/diff")).json()
    assert default["base"]["id"] == str(base)
    assert default["matching"] == "rules"
    # The scans never recorded collector versions.
    assert default["scope"]["method_known"] is False
