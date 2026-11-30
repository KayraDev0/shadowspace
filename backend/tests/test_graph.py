"""The footprint graph built from stored assets (no database: see test_graph_api.py)."""

import time
import uuid
from typing import Any

from app.models.enums import Confidence, Severity
from app.schemas.graph import FindingLinks, GraphOut, GroupKind, GroupMode, NodeKind
from app.services.graph import (
    ASN_GROUP_MIN,
    AUTO_LARGE,
    EXPAND_LIMIT,
    IP_GROUP_MIN,
    PATTERN_GROUP_MIN,
    AssetRow,
    FindingRow,
    GraphInput,
    GraphOptions,
    RelationRow,
    build_graph,
    provider_of,
)


class Scan:
    def __init__(self, domain: str = "example.com") -> None:
        self.domain = domain
        self.ids: dict[tuple[str, str], uuid.UUID] = {}
        self.assets: list[AssetRow] = []
        self.relations: list[RelationRow] = []
        self.findings: list[FindingRow] = []
        self.root = self.add("domain", domain)

    def add(self, kind: str, value: str, **attributes: Any) -> uuid.UUID:
        key = (kind, value)
        if key not in self.ids:
            self.ids[key] = uuid.uuid4()
            self.assets.append(AssetRow(self.ids[key], kind, value, attributes))
        return self.ids[key]

    def host(self, name: str, *ips: str, **attributes: Any) -> uuid.UUID:
        attributes.setdefault("confidence", "high")
        host = self.add("subdomain", name, **attributes)
        self.link(self.root, host, "has_subdomain")
        for ip in ips:
            self.link(host, self.add("ip", ip), "resolves_to")
        return host

    def link(self, source: uuid.UUID, target: uuid.UUID, kind: str) -> None:
        self.relations.append(RelationRow(source, target, kind))

    def finding(
        self,
        severity: Severity,
        affected: list[uuid.UUID] | None,
        evidence: dict[str, Any] | None = None,
    ) -> uuid.UUID:
        finding_id = uuid.uuid4()
        values = None if affected is None else [str(i) for i in affected]
        self.findings.append(FindingRow(finding_id, self.root, severity, values, evidence))
        return finding_id

    def graph(self, **options: Any) -> GraphOut:
        data = GraphInput(self.domain, self.domain, self.assets, self.relations, self.findings)
        return build_graph(data, GraphOptions(**options))


def by_label(graph: GraphOut) -> dict[str, Any]:
    return {node.label: node for node in graph.nodes}


def edge_pairs(graph: GraphOut) -> set[tuple[str, str, str]]:
    labels = {node.id: node.label for node in graph.nodes}
    return {(labels[e.source], labels[e.target], e.type) for e in graph.edges}


def test_nodes_and_edges_point_away_from_the_domain() -> None:
    scan = Scan()
    scan.host("www.example.com", "192.0.2.1")
    mx = scan.add("mx", "mail.example.net", priority=10)
    ns = scan.add("ns", "ns1.example.net")
    txt = scan.add("txt", "v=spf1 -all")
    for record, kind in ((mx, "mx_of"), (ns, "ns_of"), (txt, "txt_of")):
        scan.link(record, scan.root, kind)

    graph = scan.graph()
    assert graph.nodes[0].root and graph.nodes[0].label == "example.com"
    assert graph.root_id == graph.nodes[0].id
    assert edge_pairs(graph) == {
        ("example.com", "www.example.com", "has_subdomain"),
        ("www.example.com", "192.0.2.1", "resolves_to"),
        ("example.com", "mail.example.net", "mx_of"),
        ("example.com", "ns1.example.net", "ns_of"),
        ("example.com", "v=spf1 -all", "txt_of"),
    }
    assert {e.type for e in graph.edges if e.reversed} == {"mx_of", "ns_of", "txt_of"}
    assert by_label(graph)["mail.example.net"].facts == {"priority": 10}
    assert graph.finding_links is FindingLinks.NONE


def test_one_certificate_node_joins_the_hosts_sharing_it() -> None:
    scan = Scan()
    cert = scan.add("cert", "ab" * 32, subject_cn="*.example.com", issuer_org="Example CA")
    for name in ("a.example.com", "b.example.com", "c.example.com"):
        problems = ["expiring"] if name == "a.example.com" else []
        host = scan.host(name, tls={"status": "ok", "problems": problems})
        scan.link(cert, host, "issued_for")

    graph = scan.graph()
    (node,) = [n for n in graph.nodes if n.kind is NodeKind.CERT]
    shared = {(s, t) for s, t, kind in edge_pairs(graph) if kind == "issued_for"}
    assert shared == {(f"{n}.example.com", "ab" * 32) for n in "abc"}
    assert all(e.reversed for e in graph.edges if e.type == "issued_for")
    assert node.facts["hosts"] == 3 and node.facts["wildcard"] is True
    assert (node.facts["validity"], node.facts["problems"]) == ("problems", ["expiring"])


def test_findings_are_placed_on_their_assets() -> None:
    scan = Scan()
    a = scan.host("a.example.com", "192.0.2.1")
    scan.host("b.example.com")
    ip = scan.ids[("ip", "192.0.2.1")]
    high = scan.finding(Severity.HIGH, [a, ip])
    low = scan.finding(Severity.LOW, [a])
    scan.finding(Severity.MEDIUM, [])  # nothing listed: the scanned domain

    nodes = by_label(scan.graph())
    assert (nodes["a.example.com"].severity, nodes["a.example.com"].finding_ids) == (
        Severity.HIGH,
        [high, low],
    )
    assert nodes["192.0.2.1"].finding_count == 1
    assert nodes["example.com"].severity is Severity.MEDIUM
    assert nodes["b.example.com"].severity is None
    assert scan.graph().finding_links is FindingLinks.STORED


def test_older_findings_are_matched_by_name_and_flagged() -> None:
    scan = Scan()
    scan.host("a.example.com")
    scan.finding(Severity.HIGH, None, {"web.missing_hsts.names": [{"host": "a.example.com"}]})
    # Lists that are not host lists are not matched, even when a value equals an asset.
    scan.add("txt", "v=spf1 -all")
    scan.finding(Severity.LOW, None, {"email.spf.records": ["v=spf1 -all"]})

    graph = scan.graph()
    nodes = by_label(graph)
    assert nodes["a.example.com"].severity is Severity.HIGH
    assert nodes["example.com"].severity is Severity.LOW
    assert graph.finding_links is FindingLinks.MATCHED
    scan.finding(Severity.INFO, [])
    assert scan.graph().finding_links is FindingLinks.MIXED


def test_low_confidence_names_are_hidden_by_default() -> None:
    scan = Scan()
    scan.host("kept.example.com")
    scan.host("old.example.com", confidence="low")
    noisy = scan.host("noted.example.com", confidence="low")
    scan.finding(Severity.LOW, [noisy])

    graph = scan.graph()
    assert set(by_label(graph)) == {"example.com", "kept.example.com", "noted.example.com"}
    assert graph.stats.hidden.low_confidence == 1
    everything = scan.graph(min_confidence=Confidence.LOW)
    assert "archive" in by_label(everything)["old.example.com"].badges


def test_tier2_sources_become_badges() -> None:
    scan = Scan()
    scan.host("dev.example.com", sources=["dns_bruteforce", "crtsh"])
    scan.host("dev2.example.com", sources=["permutation"])
    scan.host("int.example.com", sources=["axfr", "dns_bruteforce"])
    scan.host("www.example.com", sources=["crtsh"])

    nodes = by_label(scan.graph())
    assert nodes["dev.example.com"].badges == ["dns_bruteforce"]
    assert nodes["dev2.example.com"].badges == ["permutation"]
    assert nodes["int.example.com"].badges == ["dns_bruteforce", "axfr"]
    assert nodes["www.example.com"].badges == []


def test_type_filter_keeps_the_domain() -> None:
    scan = Scan()
    scan.host("a.example.com", "192.0.2.1")
    graph = scan.graph(kinds=frozenset({NodeKind.IP}))
    assert set(by_label(graph)) == {"example.com", "192.0.2.1"}
    assert graph.stats.hidden.type_filter == 1


def test_only_findings_keeps_the_path_to_them() -> None:
    scan = Scan()
    scan.host("a.example.com", "192.0.2.1")
    scan.host("b.example.com", "192.0.2.2")
    scan.finding(Severity.HIGH, [scan.ids[("ip", "192.0.2.1")]])

    graph = scan.graph(with_findings=True)
    assert edge_pairs(graph) == {
        ("example.com", "a.example.com", "has_subdomain"),
        ("a.example.com", "192.0.2.1", "resolves_to"),
    }
    assert graph.stats.hidden.without_findings == 2


def test_takeover_chain_is_highlighted() -> None:
    scan = Scan()
    shop = scan.host("shop.example.com", takeover={"state": "claimable", "service": "Azure"})
    alias = scan.add("domain", "shop.azurewebsites.net", external=True)
    end = scan.add("domain", "waws.cloudapp.net", external=True)
    scan.link(shop, alias, "cname_to")
    scan.link(alias, end, "cname_to")
    scan.host("www.example.com")

    graph = scan.graph()
    nodes = by_label(graph)
    assert "takeover" in nodes["shop.example.com"].badges
    assert nodes["shop.example.com"].facts["takeover"]["state"] == "claimable"
    assert nodes["shop.azurewebsites.net"].kind is NodeKind.EXTERNAL
    assert "takeover_chain" in nodes["waws.cloudapp.net"].badges
    labels = {n.id: n.label for n in graph.nodes}
    assert {(labels[e.source], labels[e.target]) for e in graph.edges if e.highlight} == {
        ("shop.example.com", "shop.azurewebsites.net"),
        ("shop.azurewebsites.net", "waws.cloudapp.net"),
    }


def numbered(scan: Scan, count: int, stem: str = "node", ip: str | None = None) -> None:
    for index in range(count):
        scan.host(f"{stem}{index}.example.com", *([ip] if ip else []))


def test_numbered_names_are_grouped_above_the_threshold() -> None:
    scan = Scan()
    numbered(scan, PATTERN_GROUP_MIN, ip="192.0.2.1")
    numbered(scan, PATTERN_GROUP_MIN - 1, stem="small")

    graph = scan.graph()
    (group,) = [n for n in graph.nodes if n.kind is NodeKind.GROUP]
    assert group.label == "node#.example.com"
    assert group.group is not None
    assert (group.group.kind, group.group.size, group.group.hidden) == (
        GroupKind.PATTERN,
        PATTERN_GROUP_MIN,
        PATTERN_GROUP_MIN,
    )
    assert group.group.sample == ["node0.example.com", "node1.example.com", "node2.example.com"]
    # Edges of the members are joined, with the number of assets behind them.
    counts = {
        (e.source, e.target): e.count for e in graph.edges if group.id in (e.source, e.target)
    }
    assert sorted(counts.values()) == [PATTERN_GROUP_MIN, PATTERN_GROUP_MIN]
    assert sum(n.label.startswith("small") for n in graph.nodes) == PATTERN_GROUP_MIN - 1
    assert graph.stats.grouped == PATTERN_GROUP_MIN
    assert scan.graph(group=frozenset({GroupMode.NONE})).stats.grouped == 0


def test_protected_names_are_never_grouped() -> None:
    scan = Scan()
    scan.domain = "w1.example.com"  # the scan target and www of it stay single
    scan.add("domain", "w1.example.com")
    numbered(scan, PATTERN_GROUP_MIN + 4, stem="w")
    scan.host("www.w1.example.com")
    flagged = scan.ids[("subdomain", "w2.example.com")]
    scan.finding(Severity.LOW, [flagged])
    taken = scan.host("w5.example.com")
    scan.assets[:] = [
        AssetRow(a.id, a.type, a.value, {**a.attributes, "takeover": {"state": "dangling"}})
        if a.id == taken
        else a
        for a in scan.assets
    ]

    data = GraphInput("w1.example.com", "example.com", scan.assets, scan.relations, scan.findings)
    graph = build_graph(data)
    single = {n.label for n in graph.nodes if n.kind is not NodeKind.GROUP}
    assert {"example.com", "w1.example.com", "w2.example.com", "w5.example.com"} <= single
    (group,) = [n for n in graph.nodes if n.kind is NodeKind.GROUP]
    # w1 (the scan target), w2 (a finding) and w5 (takeover) stay out.
    assert group.group is not None and group.group.size == PATTERN_GROUP_MIN + 4 - 3


def test_changes_mark_nodes_and_count_inside_groups() -> None:
    scan = Scan()
    numbered(scan, PATTERN_GROUP_MIN)
    scan.host("solo.example.com")
    changes = {
        ("subdomain", "node0.example.com"): "new",
        ("subdomain", "node1.example.com"): "new",
        ("subdomain", "node2.example.com"): "changed",
        ("subdomain", "solo.example.com"): "changed",
    }

    graph = scan.graph(changes=changes)
    (group,) = [n for n in graph.nodes if n.kind is NodeKind.GROUP]
    assert group.group is not None and group.group.changes == {"changed": 1, "new": 2}
    assert by_label(graph)["solo.example.com"].change == "changed"

    expanded = scan.graph(changes=changes, expand=frozenset({"pattern:node#.example.com"}))
    assert by_label(expanded)["node0.example.com"].change == "new"
    plain = scan.graph()
    assert all(n.change is None for n in plain.nodes)
    assert all(n.group is None or n.group.changes == {} for n in plain.nodes)


def test_expanding_a_group_draws_its_members() -> None:
    scan = Scan()
    numbered(scan, EXPAND_LIMIT + 5)
    key = "pattern:node#.example.com"

    expanded = scan.graph(expand=frozenset({key}))
    members = [n for n in expanded.nodes if n.member_of == key]
    assert len(members) == EXPAND_LIMIT
    (rest,) = [n for n in expanded.nodes if n.kind is NodeKind.GROUP]
    assert rest.group is not None and (rest.group.key, rest.group.hidden) == (key, 5)

    small = Scan()
    numbered(small, PATTERN_GROUP_MIN)
    graph = small.graph(expand=frozenset({key, "pattern:unknown"}))
    assert not [n for n in graph.nodes if n.kind is NodeKind.GROUP]
    assert sum(n.member_of == key for n in graph.nodes) == PATTERN_GROUP_MIN


def large_scan(names: int) -> Scan:
    """Distinct names (no numbering) on 50 addresses in 5 networks."""
    scan = Scan()
    networks = [scan.add("asn", f"AS6449{n}", organization="Example") for n in range(5)]
    for index in range(names):
        ip = f"198.51.{index % 50}.1"
        name = "".join(chr(97 + int(d)) for d in str(index)) + ".example.com"
        scan.host(name, ip)
        scan.link(scan.ids[("ip", ip)], networks[index % 5], "announced_by")
    return scan


def test_large_graphs_group_by_address_and_network() -> None:
    graph = large_scan(AUTO_LARGE + 100).graph()
    assert graph.grouping.auto_large
    assert set(graph.grouping.applied) == {
        GroupKind.PATTERN,
        GroupKind.IP,
        GroupKind.ASN,
        GroupKind.MX,
        GroupKind.NS,
    }
    kinds = {n.group.kind for n in graph.nodes if n.group}
    assert kinds == {GroupKind.IP, GroupKind.ASN}
    # Names on one address point at the network group holding that address.
    (ip_group,) = [n for n in graph.nodes if n.group and n.label == "198.51.0.1"]
    targets = {e.target for e in graph.edges if e.source == ip_group.id}
    assert targets == {"g:asn:AS64490"}
    assert all(
        n.group.size >= ASN_GROUP_MIN
        for n in graph.nodes
        if n.group and n.group.kind is GroupKind.ASN
    )

    small = large_scan(100).graph()
    assert not small.grouping.auto_large and small.stats.grouped == 0
    shared = Scan()
    numbered(shared, 12, ip="192.0.2.1")
    assert shared.graph(group=frozenset({GroupMode.IP})).stats.grouped == 12


def test_node_limit_moves_the_rest_into_a_group() -> None:
    scan = Scan()
    for index in range(120):
        scan.host("".join(chr(97 + int(d)) for d in f"{index:03}") + ".example.com")
    graph = scan.graph(max_nodes=50, group=frozenset({GroupMode.NONE, GroupMode.AUTO}))
    assert graph.stats.nodes == 50
    assert graph.grouping.limited
    (rest,) = [n for n in graph.nodes if n.group]
    assert rest.group is not None and rest.group.kind is GroupKind.REST
    assert rest.group.size == 120 - 48


def test_ten_thousand_names_stay_small_and_fast() -> None:
    scan = large_scan(10_000)
    scan.finding(Severity.HIGH, [scan.ids[("ip", "198.51.0.1")]])
    started = time.perf_counter()
    graph = scan.graph()
    took = time.perf_counter() - started
    body = graph.model_dump_json()
    assert took < 1.5, took
    assert len(body) < 100_000, len(body)
    assert graph.stats.nodes < 100


def test_dns_providers() -> None:
    assert provider_of("alt1.aspmx.l.google.com") == ("google", "Google")
    assert provider_of("ns-1588.awsdns-06.co.uk") == ("awsdns", "AWS Route 53")
    assert provider_of("ns-cloud-c1.googledomains.com")[1] == "Google Cloud DNS"
    assert provider_of("mx1.mail.example.net") == ("example", "example.net")


def test_mail_and_name_servers_are_grouped_by_provider() -> None:
    scan = Scan()
    for name in ("aspmx.l.google.com", *(f"alt{n}.aspmx.l.google.com" for n in range(1, 5))):
        scan.link(scan.add("mx", name, priority=10), scan.root, "mx_of")
    scan.link(scan.add("mx", "mx.example.net", priority=20), scan.root, "mx_of")
    for name in ("ns-557.awsdns-05.net", "ns-136.awsdns-17.com", "ns-1588.awsdns-06.co.uk"):
        scan.link(scan.add("ns", name), scan.root, "ns_of")

    graph = scan.graph()
    groups = {n.label: n.group for n in graph.nodes if n.group}
    assert {label: (g.kind, g.size) for label, g in groups.items() if g} == {
        "Google": (GroupKind.MX, 5),
        "AWS Route 53": (GroupKind.NS, 3),
    }
    # A provider with one record stays a record; groups hang off the domain like records.
    assert "mx.example.net" in by_label(graph)
    assert ("example.com", "Google", "mx_of") in edge_pairs(graph)
    opened = scan.graph(expand=frozenset({"ns:awsdns"}))
    assert sum(n.member_of == "ns:awsdns" for n in opened.nodes) == 3
    assert scan.graph(group=frozenset({GroupMode.NONE})).stats.grouped == 0


def test_one_network_is_one_node() -> None:
    scan = Scan()
    network = scan.add("asn", "AS16509", organization="Example")
    for ip in ("192.0.2.1", "192.0.2.2"):
        scan.host(f"h{ip[-1]}.example.com", ip)
        scan.link(scan.ids[("ip", ip)], network, "announced_by")
    graph = scan.graph()
    assert [n.label for n in graph.nodes if n.kind is NodeKind.ASN] == ["AS16509"]
    assert sum(e.type == "announced_by" for e in graph.edges) == 2


def test_address_grouping_counts_the_risky_hosts_it_leaves_out() -> None:
    scan = Scan()
    numbered(scan, IP_GROUP_MIN + 2, stem="h", ip="192.0.2.1")
    risky = scan.ids[("subdomain", "h3.example.com")]
    scan.finding(Severity.HIGH, [risky])
    graph = scan.graph(group=frozenset({GroupMode.IP}))
    (group,) = [n.group for n in graph.nodes if n.group]
    assert group is not None and group.size == IP_GROUP_MIN + 1
    assert graph.grouping.risky_kept == 1
    assert "h3.example.com" in by_label(graph)
