"""End to end with contact allowed: every Aşama 3 step, through the database and the API."""

import json
from typing import Any

import httpx
import respx

from app.collectors.base import (
    AssetIn,
    BaseCollector,
    CollectorResult,
    InvestigationContext,
)
from app.collectors.internetdb_collector import API_URL
from app.collectors.tls_collector import Handshake, TlsCollector
from app.core.config import Settings
from app.core.gate import AddressGate
from app.core.http import InspectionClient
from app.models.enums import AssetType
from app.services.registry import build_collectors
from tests.certs import issue
from tests.fakes import Zone, fixture_text
from tests.test_investigations import ClientFactory, api, investigate

__all__ = ["api"]  # the imported fixture

WEB_IP = "93.184.215.14"
DIRECT_IP = "93.184.215.15"

ZONE: Zone = {
    **json.loads(fixture_text("asn/records.json")),
    "example.com": {"A": [WEB_IP]},
    "www.example.com": {"A": [WEB_IP]},
    "db.example.com": {"A": [DIRECT_IP]},
    "shop.example.com": {"CNAME": ["gone-shop.azurewebsites.net."]},
}


class FakeSource(BaseCollector):
    name = "fake_source"
    namespace = "fake_source"
    tier = 0
    provides_discoveries = True

    async def collect(self, ctx: InvestigationContext) -> CollectorResult:
        names = ("www", "db", "shop")
        return CollectorResult(
            assets=[AssetIn(type=AssetType.SUBDOMAIN, value=f"{n}.example.com") for n in names]
        )


async def public(host: str, port: int) -> list[str]:
    return [DIRECT_IP if host.startswith("db") else WEB_IP]


async def self_signed(address: str, server_name: str) -> Handshake:
    certificate = issue("www.example.com", sans=["www.example.com"]).certificate
    return Handshake("TLSv1.3", "TLS_AES_256_GCM_SHA384", (certificate,))


def site(request: httpx.Request) -> httpx.Response:
    if request.url.path != "/":
        return httpx.Response(404)
    return httpx.Response(
        200,
        headers={"Content-Type": "text/html", "Server": "nginx/1.25.3"},
        text=fixture_text("http/home.html"),
    )


async def test_surface_results_are_stored_and_grouped(
    api: ClientFactory, rdap_routes: respx.MockRouter
) -> None:
    rdap_routes.get(f"{API_URL}{WEB_IP}").respond(404)
    rdap_routes.get(f"{API_URL}{DIRECT_IP}").respond(
        200, text=fixture_text("internetdb/exposed.json")
    )
    settings = Settings(http_rate_per_s=1000, http_burst=1000)
    inspect = InspectionClient(settings, AddressGate(), httpx.MockTransport(site))
    own = {"targets", "tls", "http", "tech", "internetdb", "asn", "takeover", "subdomain_dns"}
    collectors: list[BaseCollector] = [c for c in build_collectors() if c.name in own]
    collectors = [c for c in collectors if c.name != "tls"]
    collectors += [FakeSource(), TlsCollector(self_signed, rate_per_s=1000)]

    client = api(
        zone=ZONE,
        collectors=collectors,
        context={"inspect": inspect, "target_resolve": public},
    )
    try:
        detail = await investigate(client, "example.com")
    finally:
        await inspect.aclose()

    states = {c["name"]: (c["status"], c["errors"]) for c in detail["collectors"]}
    assert all(state == ("done", []) for state in states.values()), states
    base = f"/api/investigations/{detail['id']}"
    items = (await client.get(f"{base}/findings", params={"limit": 100})).json()["items"]
    findings = {f["rule_id"]: f for f in items}
    # One finding per rule, however many hosts it concerns.
    assert len(findings) == len(items)

    def hosts(rule_id: str, fact: str) -> list[str]:
        return [e["host"] for e in findings[rule_id]["evidence"][fact]]

    everyone = ["example.com", "www.example.com", "db.example.com"]
    assert hosts("WEB-002", "web.missing_hsts.names") == everyone
    assert hosts("TLS-003", "tls.self_signed.names") == everyone
    assert hosts("TLS-004", "tls.hostname_mismatch.names") == ["example.com", "db.example.com"]
    assert hosts("TAKEOVER-001", "takeover.claimable.names") == ["shop.example.com"]
    assert {"EXPOSURE-001", "EXPOSURE-002", "EXPOSURE-003", "WEB-001", "WEB-007"} <= set(findings)

    grades = {g["category"]: g["grade"] for g in detail["grades"]}
    assert (grades["takeover"], grades["exposure"]) == ("F", "D")
    assert grades["tls"] and grades["web"]

    counts = detail["asset_counts"]
    assert counts["cert"] == 3
    assert counts["asn"] == 2
    assert counts["technology"] >= 2
    relations = (await client.get(f"{base}/relations", params={"limit": 500})).json()["items"]
    assert {"issued_for", "runs", "announced_by"} <= {r["type"] for r in relations}

    assets = (await client.get(f"{base}/assets", params={"limit": 500})).json()["items"]
    by_key = {(a["type"], a["value"]): a["attributes"] for a in assets}
    www = by_key[("subdomain", "www.example.com")]
    # What each step learned about a host ends up on one asset.
    assert www["contact"] == "selected"
    assert www["tls"]["status"] == "ok"
    assert (www["http"]["status"], www["http"]["title"]) == (200, "Example & Co — Home")
    assert {t["name"] for t in www["technologies"]} >= {"nginx", "WordPress"}
    assert by_key[("subdomain", "shop.example.com")]["takeover"]["state"] == "claimable"
    ip: dict[str, Any] = by_key[("ip", DIRECT_IP)]
    assert (ip["asn"], ip["internetdb"]["ports"]) == (64501, [80, 443, 3306, 3389])
    assert ip["public"] is True
    assert detail["facts"]["tech"]["technologies"]

    # Each finding names the assets it concerns, so the graph can place it.
    value_of = {a["id"]: a["value"] for a in assets}

    def affected(rule_id: str) -> list[str]:
        return [value_of[i] for i in findings[rule_id]["evidence"]["affected_asset_ids"]]

    assert all(f["evidence"]["affected_asset_ids"] for f in items)
    assert affected("WEB-002") == everyone
    assert affected("TAKEOVER-001") == ["shop.example.com"]
    assert affected("EXPOSURE-001") == [DIRECT_IP]
    assert set(affected("EXPOSURE-003")) == {"db.example.com", DIRECT_IP}

    graph = (await client.get(f"{base}/graph")).json()
    assert graph["finding_links"] == "stored"
    nodes = {n["label"]: n for n in graph["nodes"]}
    labels = {n["id"]: n["label"] for n in graph["nodes"]}
    shop = nodes["shop.example.com"]
    assert "takeover" in shop["badges"] and shop["severity"] == "critical"
    assert nodes["gone-shop.azurewebsites.net"]["kind"] == "external"
    assert [
        (labels[e["source"]], labels[e["target"]]) for e in graph["edges"] if e["highlight"]
    ] == [("shop.example.com", "gone-shop.azurewebsites.net")]
    assert nodes[DIRECT_IP]["severity"] == "high"  # EXPOSURE-001
    # Hosts point at their certificates; each self-signed certificate is its own node.
    issued = [e for e in graph["edges"] if e["type"] == "issued_for"]
    assert len(issued) == 3 and all(e["reversed"] for e in issued)
    assert {nodes[labels[e["target"]]]["kind"] for e in issued} == {"cert"}
