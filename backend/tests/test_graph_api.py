"""`GET /api/investigations/{id}/graph` against the database, including a 10,000-name scan."""

import time
import uuid
from typing import Any

from sqlalchemy import insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.models import Asset, Finding, Investigation, Relation
from app.models.enums import Confidence, InvestigationStatus, Severity
from tests.test_investigations import ClientFactory, api

__all__ = ["api"]  # the imported fixture

NAMES = 10_000


def finding(investigation_id: uuid.UUID, asset_id: uuid.UUID, **evidence: Any) -> dict[str, Any]:
    return {
        "investigation_id": investigation_id,
        "asset_id": asset_id,
        "rule_id": "TEST-001",
        "category": "web",
        "severity": Severity.HIGH,
        "confidence": Confidence.HIGH,
        "title_tr": "t",
        "title_en": "t",
        "evidence": evidence,
        "explanation_tr": "t",
        "explanation_en": "t",
        "remediation_tr": "t",
        "remediation_en": "t",
    }


async def store_scan(
    sessions: async_sessionmaker[AsyncSession],
) -> tuple[uuid.UUID, dict[str, uuid.UUID]]:
    """Numbered names and distinct names on 40 addresses in 4 networks."""
    investigation_id = uuid.uuid4()
    ids: dict[str, uuid.UUID] = {}
    assets: list[dict[str, Any]] = []
    relations: list[dict[str, Any]] = []

    def asset(kind: str, value: str, **attributes: Any) -> uuid.UUID:
        if value not in ids:
            ids[value] = uuid.uuid4()
            assets.append(
                {
                    "id": ids[value],
                    "investigation_id": investigation_id,
                    "type": kind,
                    "value": value,
                    "attributes": attributes,
                }
            )
        return ids[value]

    def link(source: uuid.UUID, target: uuid.UUID, kind: str) -> None:
        relations.append(
            {
                "investigation_id": investigation_id,
                "source_asset_id": source,
                "target_asset_id": target,
                "type": kind,
            }
        )

    root = asset("domain", "example.com")
    mx = asset("mx", "mail.example.net", priority=10)
    link(mx, root, "mx_of")
    networks = [asset("asn", f"AS6449{n}", organization="Example") for n in range(4)]
    cves = [f"CVE-2024-{n:05}" for n in range(200)]
    for n in range(40):
        ip = asset(
            "ip", f"198.51.100.{n}", asn=64490 + n % 4, internetdb={"ports": [80], "cves": cves}
        )
        link(ip, networks[n % 4], "announced_by")
    for index in range(NAMES):
        # Half are numbered (`node#`), half have distinct names.
        stem = f"node{index}" if index % 2 else "".join(chr(97 + int(d)) for d in str(index))
        confidence = "low" if index % 10 == 0 else "high"
        host = asset("subdomain", f"{stem}.example.com", confidence=confidence, status="resolved")
        link(root, host, "has_subdomain")
        link(host, ids[f"198.51.100.{index % 40}"], "resolves_to")

    async with sessions() as session:
        session.add(
            Investigation(
                id=investigation_id,
                domain="example.com",
                registrable_domain="example.com",
                status=InvestigationStatus.DONE,
                progress=100,
                collector_status={},
            )
        )
        await session.flush()
        await session.execute(insert(Asset), assets)
        await session.execute(insert(Relation), relations)
        await session.execute(
            insert(Finding),
            [
                finding(investigation_id, root, affected_asset_ids=[str(ids["198.51.100.7"])]),
                # Stored before findings recorded their assets.
                finding(
                    investigation_id,
                    root,
                    **{"web.missing_hsts.names": [{"host": "bc.example.com"}]},
                ),
            ],
        )
        await session.commit()
    return investigation_id, ids


async def test_large_scan_graph_is_small_fast_and_complete(
    api: ClientFactory, db_sessions: async_sessionmaker[AsyncSession]
) -> None:
    investigation_id, ids = await store_scan(db_sessions)
    client = api()
    url = f"/api/investigations/{investigation_id}/graph"

    started = time.perf_counter()
    response = await client.get(url)
    took = time.perf_counter() - started
    assert response.status_code == 200, response.text
    graph = response.json()
    print(f"\ngraph: {len(response.content)} bytes, {took * 1000:.0f} ms, {graph['stats']}")
    assert took < 3.0, took
    assert len(response.content) < 300_000

    stats = graph["stats"]
    assert stats["assets"] == NAMES + 46
    assert stats["hidden"]["low_confidence"] == NAMES // 10
    assert graph["grouping"]["auto_large"] is True
    assert graph["finding_links"] == "mixed"
    nodes = {n["label"]: n for n in graph["nodes"]}
    assert nodes["198.51.100.7"]["severity"] == "high"
    assert nodes["bc.example.com"]["severity"] == "high"
    # Only the facts the graph shows travel: no CVE lists.
    assert nodes["198.51.100.7"]["facts"] == {"asn": 64493, "ports": [80]}
    assert "cves" not in response.text
    (numbered,) = [n for n in graph["nodes"] if n["group"] and n["group"]["kind"] == "pattern"]
    assert numbered["label"] == "node#.example.com"
    assert numbered["group"]["size"] == NAMES // 2
    # Every asset that is not hidden is drawn on its own or counted in a group.
    shown = sum(1 for n in graph["nodes"] if not n["group"])
    assert shown + stats["grouped"] == NAMES + 46 - NAMES // 10
    mx_edge = next(e for e in graph["edges"] if e["type"] == "mx_of")
    assert (mx_edge["source"], mx_edge["reversed"]) == (str(ids["example.com"]), True)

    expanded = (await client.get(url, params={"expand": numbered["group"]["key"]})).json()
    members = [n for n in expanded["nodes"] if n["member_of"] == numbered["group"]["key"]]
    assert len(members) == 300

    only = (await client.get(url, params={"with_findings": True})).json()
    assert {n["label"] for n in only["nodes"]} >= {"example.com", "198.51.100.7", "bc.example.com"}
    ips = (await client.get(url, params=[("types", "ip"), ("types", "asn")])).json()
    assert {n["kind"] for n in ips["nodes"]} <= {"domain", "ip", "asn", "group"}


async def test_unknown_investigation_and_bad_parameters(
    api: ClientFactory, db_sessions: async_sessionmaker[AsyncSession]
) -> None:
    client = api()
    assert (await client.get(f"/api/investigations/{uuid.uuid4()}/graph")).status_code == 404
    async with db_sessions() as session:
        row = Investigation(
            domain="example.com", registrable_domain="example.com", collector_status={}
        )
        session.add(row)
        await session.commit()
    url = f"/api/investigations/{row.id}/graph"
    empty = (await client.get(url)).json()
    assert (empty["nodes"], empty["root_id"], empty["finding_links"]) == ([], None, "none")
    for params in ({"types": "nope"}, {"max_nodes": 10}, {"group": "everything"}):
        assert (await client.get(url, params=params)).status_code == 422, params
    # Without a comparable earlier scan, marking changes leaves the graph as it is.
    marked = await client.get(url, params={"changes": "true"})
    assert marked.status_code == 200
    assert marked.json()["nodes"] == []
