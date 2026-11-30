"""Builds the footprint graph from stored assets, relations and findings.

Read-only: the stored relations keep their direction; the response turns `mx_of`, `ns_of`,
`txt_of` and `issued_for` around so every edge points away from the scanned domain.
Large scans are made readable by grouping on the server (numbered names, names on the same
addresses, addresses in the same network). Nodes with findings, takeover candidates, the
scanned domain and `www` are never grouped.
"""

import re
import time
import uuid
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import func, literal_column, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.analyzers.risk_engine import AFFECTED_KEY, ENTRY_KEYS
from app.collectors.name_ranking import pattern_of
from app.core.validation import registrable_domain
from app.models import Asset, Finding, Investigation, Relation
from app.models.enums import AssetType, Confidence, Severity
from app.schemas.graph import (
    FindingLinks,
    GraphEdge,
    GraphGroup,
    GraphGrouping,
    GraphNode,
    GraphOut,
    GraphStats,
    GroupKind,
    GroupMode,
    HiddenCounts,
    NodeKind,
)

# Stored as record -> domain (or cert -> host); drawn domain -> record.
REVERSED = frozenset({"mx_of", "ns_of", "txt_of", "issued_for"})
PATTERN_GROUP_MIN = 10
IP_GROUP_MIN = 10
ASN_GROUP_MIN = 5
DNS_GROUP_MIN = 2
# Above this many nodes `auto` also groups by address and network.
AUTO_LARGE = 500
# Members drawn on their own when a group is expanded; the rest stay in the group.
EXPAND_LIMIT = 300
SAMPLE_SIZE = 3
TXT_LABEL_MAX = 80
MAX_PORTS = 20

_SEVERITY_RANK = {severity: rank for rank, severity in enumerate(Severity)}
_CONFIDENCE_RANK = {Confidence.LOW: 0, Confidence.MEDIUM: 1, Confidence.HIGH: 2}
_KIND_ORDER = {kind: rank for rank, kind in enumerate(NodeKind)}
# A listed value names the first asset type that exists with it.
_VALUE_TYPES = (
    AssetType.SUBDOMAIN,
    AssetType.DOMAIN,
    AssetType.IP,
    AssetType.MX,
    AssetType.NS,
)


# Provider names for common mail and DNS hosts, by the registered name without its number.
PROVIDERS = {
    "google": "Google",
    "googlemail": "Google",
    "googledomains": "Google Cloud DNS",
    "awsdns": "AWS Route 53",
    "cloudflare": "Cloudflare",
    "azure-dns": "Azure DNS",
    "outlook": "Microsoft 365",
    "domaincontrol": "GoDaddy",
    "nsone": "NS1",
    "ultradns": "UltraDNS",
    "dnsmadeeasy": "DNS Made Easy",
    "akam": "Akamai",
    "zoho": "Zoho",
    "pphosted": "Proofpoint",
    "mimecast": "Mimecast",
    "yandex": "Yandex",
    "digitalocean": "DigitalOcean",
}
_NUMBERED = re.compile(r"-?\d+$")


def provider_of(host: str) -> tuple[str, str]:
    """`ns-557.awsdns-05.net` -> (`awsdns`, `AWS Route 53`); unknown: the registered domain."""
    registered = registrable_domain(host) or host
    name, _, suffix = registered.partition(".")
    key = _NUMBERED.sub("", name) or name
    return key, PROVIDERS.get(key, f"{key}.{suffix}" if suffix else key)


@dataclass(frozen=True, slots=True)
class AssetRow:
    id: uuid.UUID
    type: str
    value: str
    # Only the keys the graph shows (see `_SLIM`), not the full attributes.
    attributes: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class RelationRow:
    source: uuid.UUID
    target: uuid.UUID
    type: str


@dataclass(frozen=True, slots=True)
class FindingRow:
    id: uuid.UUID
    asset_id: uuid.UUID | None
    severity: Severity
    # None: stored before findings recorded their assets; `evidence` is then loaded.
    affected: Sequence[str] | None
    evidence: Mapping[str, Any] | None = None


@dataclass(frozen=True)
class GraphInput:
    domain: str
    registrable_domain: str
    assets: Sequence[AssetRow]
    relations: Sequence[RelationRow]
    findings: Sequence[FindingRow]


@dataclass(frozen=True)
class GraphOptions:
    kinds: frozenset[NodeKind] | None = None
    min_confidence: Confidence = Confidence.MEDIUM
    with_findings: bool = False
    group: frozenset[GroupMode] = frozenset({GroupMode.AUTO})
    expand: frozenset[str] = frozenset()
    max_nodes: int = 1000
    # (asset type, value) -> "new" | "changed", from a diff; marks nodes and counts in groups.
    changes: Mapping[tuple[str, str], str] | None = None


@dataclass
class _Groups:
    kind: dict[str, GroupKind] = field(default_factory=dict)
    members: dict[str, list[uuid.UUID]] = field(default_factory=dict)
    owner: dict[uuid.UUID, str] = field(default_factory=dict)
    released: dict[uuid.UUID, str] = field(default_factory=dict)

    def add(self, key: str, kind: GroupKind, members: list[uuid.UUID]) -> None:
        self.kind[key] = kind
        self.members[key] = members
        for member in members:
            self.owner[member] = key


def _kind(asset: AssetRow) -> NodeKind:
    if asset.type == AssetType.DOMAIN and asset.attributes.get("external"):
        return NodeKind.EXTERNAL
    return NodeKind(asset.type)


def _confidence(asset: AssetRow) -> Confidence:
    if asset.type != AssetType.SUBDOMAIN:
        return Confidence.HIGH
    try:
        return Confidence(asset.attributes.get("confidence", Confidence.HIGH))
    except ValueError:
        return Confidence.HIGH


def listed_values(evidence: Mapping[str, Any]) -> list[str]:
    """Older findings: the names listed in their evidence (as the subdomain page matched them)."""
    values: list[str] = []
    for key, entries in evidence.items():
        if not key.endswith((".names", ".zones")) or not isinstance(entries, list):
            continue
        for entry in entries:
            if isinstance(entry, str):
                values.append(entry)
            elif isinstance(entry, Mapping):
                values.extend(entry[k] for k in ENTRY_KEYS if isinstance(entry.get(k), str))
    return values


class _Builder:
    def __init__(self, data: GraphInput, options: GraphOptions) -> None:
        self.data, self.options = data, options
        self.assets = {asset.id: asset for asset in data.assets}
        self.kinds = {key: _kind(asset) for key, asset in self.assets.items()}
        by_key = {(a.type, a.value): a.id for a in data.assets}
        self.root = by_key.get((AssetType.DOMAIN, data.domain))
        self.apex = by_key.get((AssetType.DOMAIN, data.registrable_domain))
        self.by_value: dict[str, uuid.UUID] = {}
        for value_type in reversed(_VALUE_TYPES):
            self.by_value.update({v: i for (t, v), i in by_key.items() if t == value_type})
        self.edges: dict[tuple[uuid.UUID, uuid.UUID, str], bool] = {}
        for relation in data.relations:
            if relation.source in self.assets and relation.target in self.assets:
                turned = relation.type in REVERSED
                source, target = (
                    (relation.target, relation.source)
                    if turned
                    else (relation.source, relation.target)
                )
                self.edges[(source, target, relation.type)] = turned
        self.cert_hosts: dict[uuid.UUID, list[uuid.UUID]] = defaultdict(list)
        for host, cert, kind in self.edges:  # drawn host -> cert
            if kind == "issued_for":
                self.cert_hosts[cert].append(host)
        self.hidden = HiddenCounts()
        self.findings: dict[uuid.UUID, list[FindingRow]] = defaultdict(list)
        self.candidates: set[uuid.UUID] = set()
        self.chain_nodes: set[uuid.UUID] = set()
        self.chain_edges: set[tuple[uuid.UUID, uuid.UUID, str]] = set()
        self.risky_kept = 0

    # Findings

    def place_findings(self) -> FindingLinks:
        stored = matched = 0
        for finding in self.data.findings:
            if finding.affected is not None:
                stored += 1
                ids = [i for i in map(_uuid, finding.affected) if i in self.assets]
            else:
                matched += 1
                values = listed_values(finding.evidence or {})
                ids = list(dict.fromkeys(i for v in values if (i := self.by_value.get(v))))
            if not ids and finding.asset_id in self.assets:
                ids = [finding.asset_id]
            for asset_id in ids:
                self.findings[asset_id].append(finding)
        if stored and matched:
            return FindingLinks.MIXED
        if matched:
            return FindingLinks.MATCHED
        return FindingLinks.STORED if stored else FindingLinks.NONE

    # Filters

    def filter(self) -> set[uuid.UUID]:
        options = self.options
        minimum = _CONFIDENCE_RANK[options.min_confidence]
        visible: set[uuid.UUID] = set()
        for key in self.assets:
            if key == self.root:
                visible.add(key)
            elif options.kinds is not None and self.kinds[key] not in options.kinds:
                self.hidden.type_filter += 1
            elif _rank(self.assets[key]) < minimum and key not in self.findings:
                self.hidden.low_confidence += 1
            else:
                visible.add(key)
        if options.with_findings:
            kept = self._paths_to_findings(visible)
            self.hidden.without_findings = len(visible - kept)
            visible = kept
        elif options.kinds is None:
            # Names whose only neighbours were filtered out would float around unattached.
            linked = {n for s, t, _ in self.edges if s in visible and t in visible for n in (s, t)}
            isolated = {k for k in visible if k not in linked and k != self.root}
            self.hidden.isolated = len(isolated)
            visible -= isolated
        return visible

    def _paths_to_findings(self, visible: set[uuid.UUID]) -> set[uuid.UUID]:
        """Nodes with findings, joined to the scanned domain by the shortest path."""
        neighbours: dict[uuid.UUID, list[uuid.UUID]] = defaultdict(list)
        for source, target, _ in sorted(self.edges, key=_edge_order):
            if source in visible and target in visible:
                neighbours[source].append(target)
                neighbours[target].append(source)
        parent: dict[uuid.UUID, uuid.UUID | None] = {}
        queue = [k for k in (self.root, self.apex) if k is not None and k in visible]
        parent.update(dict.fromkeys(queue))
        for current in queue:
            for neighbour in neighbours[current]:
                if neighbour not in parent:
                    parent[neighbour] = current
                    queue.append(neighbour)
        kept = {self.root} if self.root is not None else set()
        for key in visible & self.findings.keys():
            step: uuid.UUID | None = key
            while step is not None and step not in kept:
                kept.add(step)
                step = parent.get(step)
        return kept

    # Takeover

    def takeover(self, visible: set[uuid.UUID]) -> None:
        cnames: dict[uuid.UUID, list[uuid.UUID]] = defaultdict(list)
        for source, target, kind in self.edges:
            if kind == "cname_to":
                cnames[source].append(target)
        self.candidates = {k for k in visible if self.assets[k].attributes.get("takeover")}
        for start in self.candidates:
            stack, seen = [start], {start}
            while stack:
                current = stack.pop()
                for target in cnames[current]:
                    self.chain_edges.add((current, target, "cname_to"))
                    if target not in seen:
                        seen.add(target)
                        self.chain_nodes.add(target)
                        stack.append(target)

    # Grouping

    def group(self, visible: set[uuid.UUID]) -> tuple[_Groups, list[GroupKind], bool]:
        modes = self.options.group
        applied: set[GroupKind] = set()
        auto_large = False
        if GroupMode.NONE not in modes:
            applied = {
                GroupKind(m.value) for m in modes if m not in {GroupMode.AUTO, GroupMode.DNS}
            }
            if GroupMode.DNS in modes:
                applied |= {GroupKind.MX, GroupKind.NS}
            if GroupMode.AUTO in modes:
                applied |= {GroupKind.PATTERN, GroupKind.MX, GroupKind.NS}
                auto_large = len(visible) > AUTO_LARGE
                if auto_large:
                    applied |= {GroupKind.IP, GroupKind.ASN}
        groups = _Groups()
        names = {self.data.domain, self.data.registrable_domain}
        names |= {f"www.{name}" for name in names}
        protected = {k for k in (self.root, self.apex) if k is not None}
        protected |= {self.by_value[n] for n in names if n in self.by_value}
        protected |= self.findings.keys() | self.candidates | self.chain_nodes
        ordered = sorted(visible, key=lambda k: self.assets[k].value)

        def free_hosts() -> list[uuid.UUID]:
            return [
                k
                for k in ordered
                if self.kinds[k] is NodeKind.SUBDOMAIN
                and k not in protected
                and k not in groups.owner
            ]

        if GroupKind.PATTERN in applied:
            buckets: dict[str, list[uuid.UUID]] = defaultdict(list)
            for key in free_hosts():
                pattern = pattern_of(self.assets[key].value)
                if "#" in pattern:
                    buckets[pattern].append(key)
            for pattern, members in sorted(buckets.items()):
                if len(members) >= PATTERN_GROUP_MIN:
                    groups.add(f"pattern:{pattern}", GroupKind.PATTERN, members)

        if GroupKind.IP in applied:
            addresses: dict[uuid.UUID, set[str]] = defaultdict(set)
            aliases = set()
            for source, target, kind in self.edges:
                if kind == "resolves_to" and target in visible:
                    addresses[source].add(self.assets[target].value)
                elif kind == "cname_to":
                    aliases.add(source)
            by_addresses: dict[tuple[str, ...], list[uuid.UUID]] = defaultdict(list)
            for key in free_hosts():
                if addresses[key] and key not in aliases:
                    by_addresses[tuple(sorted(addresses[key]))].append(key)
            formed = set()
            for values, members in sorted(by_addresses.items()):
                if len(members) >= IP_GROUP_MIN:
                    groups.add(f"ip:{','.join(values)}", GroupKind.IP, members)
                    formed.add(values)
            risky = self.findings.keys() | self.candidates
            self.risky_kept = sum(
                1
                for key in ordered
                if key in risky
                and self.kinds[key] is NodeKind.SUBDOMAIN
                and tuple(sorted(addresses[key])) in formed
            )

        if GroupKind.ASN in applied:
            networks: dict[str, list[uuid.UUID]] = defaultdict(list)
            for source, target, kind in sorted(self.edges, key=_edge_order):
                if (
                    kind == "announced_by"
                    and source in visible
                    and target in visible
                    and source not in protected
                    and source not in groups.owner
                ):
                    networks[self.assets[target].value].append(source)
            for network, announced in sorted(networks.items()):
                members = sorted(set(announced), key=lambda k: self.assets[k].value)
                if len(members) >= ASN_GROUP_MIN:
                    groups.add(f"asn:{network}", GroupKind.ASN, members)

        for kind, group_kind in ((NodeKind.MX, GroupKind.MX), (NodeKind.NS, GroupKind.NS)):
            if group_kind not in applied:
                continue
            providers: dict[str, list[uuid.UUID]] = defaultdict(list)
            for key in ordered:
                if self.kinds[key] is kind and key not in protected:
                    providers[provider_of(self.assets[key].value)[0]].append(key)
            for provider, members in sorted(providers.items()):
                if len(members) >= DNS_GROUP_MIN:
                    groups.add(f"{group_kind.value}:{provider}", group_kind, members)

        limited = self._limit(visible, groups, protected)
        self._expand(groups)
        return groups, sorted(applied | ({GroupKind.REST} if limited else set())), auto_large

    def _limit(self, visible: set[uuid.UUID], groups: _Groups, protected: set[uuid.UUID]) -> bool:
        drawn = len(visible) - len(groups.owner) + len(groups.members)
        overflow = drawn - self.options.max_nodes
        if overflow <= 0:
            return False
        spare = [
            k
            for k in visible
            if self.kinds[k] is NodeKind.SUBDOMAIN and k not in protected and k not in groups.owner
        ]
        # The least trusted names go first, then by name from the end.
        spare.sort(key=lambda k: (-_rank(self.assets[k]), self.assets[k].value))
        moved = spare[len(spare) - min(len(spare), overflow + 1) :]
        if not moved:
            return False
        groups.add("rest", GroupKind.REST, sorted(moved, key=lambda k: self.assets[k].value))
        return True

    def _expand(self, groups: _Groups) -> None:
        for key in sorted(self.options.expand & groups.members.keys()):
            for member in groups.members[key][:EXPAND_LIMIT]:
                del groups.owner[member]
                groups.released[member] = key

    # Output

    def node(self, key: uuid.UUID, member_of: str | None) -> GraphNode:
        asset = self.assets[key]
        kind = self.kinds[key]
        confidence = _confidence(asset)
        findings = sorted(self.findings.get(key, []), key=lambda f: -_SEVERITY_RANK[f.severity])
        badges: list[str] = []
        attributes = asset.attributes
        if attributes.get("takeover"):
            badges.append("takeover")
        if key in self.chain_nodes:
            badges.append("takeover_chain")
        if key == self.apex and key != self.root:
            badges.append("apex")
        if attributes.get("status") == "wildcard":
            badges.append("wildcard")
        if attributes.get("suspicious"):
            badges.append("suspicious")
        if kind is NodeKind.IP and attributes.get("public") is False:
            badges.append("private")
        if confidence is Confidence.LOW:
            badges.append("archive")
        sources = attributes.get("sources")
        if isinstance(sources, list):
            badges += [source for source in ACTIVE_SOURCES if source in sources]
        label = asset.value
        if kind is NodeKind.TXT and len(label) > TXT_LABEL_MAX:
            label = f"{label[: TXT_LABEL_MAX - 1]}…"
        return GraphNode(
            id=str(key),
            kind=kind,
            label=label,
            confidence=confidence,
            root=key == self.root,
            severity=findings[0].severity if findings else None,
            finding_count=len(findings),
            finding_ids=[f.id for f in findings],
            badges=badges,
            facts=self._facts(key, kind),
            member_of=member_of,
            change=self._change(key),
        )

    def _change(self, key: uuid.UUID) -> str | None:
        if not self.options.changes:
            return None
        asset = self.assets[key]
        return self.options.changes.get((str(asset.type), asset.value))

    def _facts(self, key: uuid.UUID, kind: NodeKind) -> dict[str, Any]:
        a = self.assets[key].attributes
        facts: dict[str, Any]
        if kind in {NodeKind.DOMAIN, NodeKind.SUBDOMAIN}:
            tls, http = a.get("tls") or {}, a.get("http") or {}
            facts = {
                "status": a.get("status"),
                "tls": tls.get("status"),
                "tls_problems": tls.get("problems"),
                "http": http.get("status"),
                "takeover": a.get("takeover"),
            }
        elif kind is NodeKind.IP:
            ports = a.get("internetdb_ports")
            facts = {
                "asn": a.get("asn"),
                "organization": a.get("organization"),
                "provider": a.get("provider"),
                "provider_kind": a.get("provider_kind"),
                "country": a.get("country"),
                "ports": ports[:MAX_PORTS] if isinstance(ports, list) else None,
                "cve_count": a.get("internetdb_cve_count"),
            }
        elif kind is NodeKind.CERT:
            facts = self._certificate(key)
        elif kind is NodeKind.ASN:
            facts = {"organization": a.get("organization")}
        elif kind is NodeKind.MX:
            facts = {"priority": a.get("priority")}
        elif kind is NodeKind.TECHNOLOGY:
            facts = {"category": a.get("category")}
        elif kind is NodeKind.TXT:
            facts = {"value": self.assets[key].value}
        else:
            facts = {}
        return {k: v for k, v in facts.items() if v is not None}

    def _certificate(self, key: uuid.UUID) -> dict[str, Any]:
        a = self.assets[key].attributes
        hosts = self.cert_hosts[key]
        problems = sorted(
            {
                p
                for host in hosts
                for p in ((self.assets[host].attributes.get("tls") or {}).get("problems") or [])
            }
        )
        validity = "expired" if "expired" in problems else "problems" if problems else "valid"
        subject = a.get("subject_cn")
        return {
            "subject_cn": subject,
            "issuer": a.get("issuer_org") or a.get("issuer_cn"),
            "not_after": a.get("not_after"),
            "hosts": len(hosts),
            "wildcard": isinstance(subject, str) and subject.startswith("*."),
            "validity": validity,
            "problems": problems,
        }

    def group_node(self, key: str, groups: _Groups) -> GraphNode | None:
        members = groups.members[key]
        inside = [m for m in members if groups.owner.get(m) == key]
        if not inside:
            return None
        kind = groups.kind[key]
        if kind is GroupKind.REST:
            label = ""
        elif kind in {GroupKind.MX, GroupKind.NS}:
            label = provider_of(self.assets[members[0]].value)[1]
        else:
            label = key.partition(":")[2].replace(",", ", ")
        confidence = _confidence(max((self.assets[m] for m in inside), key=_rank))
        return GraphNode(
            id=_group_id(key),
            kind=NodeKind.GROUP,
            label=label,
            confidence=confidence,
            group=GraphGroup(
                key=key,
                kind=kind,
                size=len(members),
                hidden=len(inside),
                sample=[self.assets[m].value for m in inside[:SAMPLE_SIZE]],
                changes=dict(sorted(Counter(c for m in inside if (c := self._change(m))).items())),
            ),
        )


def _rank(asset: AssetRow) -> int:
    return _CONFIDENCE_RANK[_confidence(asset)]


def _uuid(value: str) -> uuid.UUID | None:
    try:
        return uuid.UUID(value)
    except (TypeError, ValueError, AttributeError):
        return None


def _group_id(key: str) -> str:
    return f"g:{key}"


def _edge_order(edge: tuple[uuid.UUID, uuid.UUID, str]) -> tuple[str, str, str]:
    return (str(edge[0]), str(edge[1]), edge[2])


def build_graph(data: GraphInput, options: GraphOptions | None = None) -> GraphOut:
    started = time.perf_counter()
    options = options or GraphOptions()
    builder = _Builder(data, options)
    links = builder.place_findings()
    visible = builder.filter()
    builder.takeover(visible)
    groups, applied, auto_large = builder.group(visible)

    def node_id(key: uuid.UUID) -> str:
        owner = groups.owner.get(key)
        return _group_id(owner) if owner else str(key)

    nodes = [
        builder.node(key, groups.released.get(key)) for key in visible if key not in groups.owner
    ]
    nodes += [n for key in groups.members if (n := builder.group_node(key, groups))]
    nodes.sort(key=lambda n: (not n.root, _KIND_ORDER[n.kind], n.label, n.id))

    edges: dict[tuple[str, str, str], GraphEdge] = {}
    for (source, target, kind), turned in builder.edges.items():
        if source not in visible or target not in visible:
            continue
        start, end = node_id(source), node_id(target)
        if start == end:
            continue
        edge = edges.get((start, end, kind))
        if edge is not None:
            edge.count += 1
            continue
        edges[(start, end, kind)] = GraphEdge(
            id=f"{start}>{end}:{kind}",
            source=start,
            target=end,
            type=kind,
            reversed=turned,
            highlight="takeover" if (source, target, kind) in builder.chain_edges else None,
        )

    return GraphOut(
        root_id=str(builder.root) if builder.root in visible else None,
        nodes=nodes,
        edges=sorted(edges.values(), key=lambda e: e.id),
        stats=GraphStats(
            assets=len(data.assets),
            relations=len(data.relations),
            nodes=len(nodes),
            edges=len(edges),
            grouped=len(groups.owner),
            hidden=builder.hidden,
            took_ms=round((time.perf_counter() - started) * 1000),
        ),
        grouping=GraphGrouping(
            applied=applied,
            auto_large=auto_large,
            limited=GroupKind.REST in applied,
            risky_kept=builder.risky_kept,
        ),
        finding_links=links,
    )


# Loading

# Tier 2 discovery methods, shown as badges so actively found names stand out.
ACTIVE_SOURCES = ("dns_bruteforce", "permutation", "axfr")

# Graph key -> path in `attributes`; full attributes can be large (CVE lists, page details).
_SLIM: dict[str, tuple[str, ...]] = {
    key: (key,)
    for key in (
        "confidence",
        "status",
        "suspicious",
        "external",
        "tls",
        "takeover",
        "asn",
        "organization",
        "provider",
        "provider_kind",
        "country",
        "public",
        "priority",
        "category",
        "subject_cn",
        "issuer_cn",
        "issuer_org",
        "not_after",
        "sources",
    )
} | {
    "http": ("http", "status"),
    "internetdb_ports": ("internetdb", "ports"),
    "internetdb_cve_count": ("internetdb", "cve_count"),
}


def _slim_attributes() -> Any:
    pairs: list[Any] = []
    for key, path in _SLIM.items():
        column: Any = Asset.attributes
        for part in path:
            column = column[part]
        # Keys are constants of this module, never user input.
        pairs += [literal_column(f"'{key}'"), column]
    return func.jsonb_strip_nulls(func.jsonb_build_object(*pairs))


async def load_graph_input(session: AsyncSession, investigation: Investigation) -> GraphInput:
    where = Asset.investigation_id == investigation.id
    asset_rows = await session.execute(
        select(Asset.id, Asset.type, Asset.value, _slim_attributes()).where(where)
    )
    assets = []
    for asset_id, kind, value, attributes in asset_rows:
        # `http` was slimmed to its status code; keep the shape the builder reads.
        if "http" in attributes:
            attributes["http"] = {"status": attributes["http"]}
        assets.append(AssetRow(asset_id, kind, value, attributes))
    relation_rows = await session.execute(
        select(Relation.source_asset_id, Relation.target_asset_id, Relation.type).where(
            Relation.investigation_id == investigation.id
        )
    )
    relations = [RelationRow(s, t, kind) for s, t, kind in relation_rows]
    finding_rows = await session.execute(
        select(
            Finding.id, Finding.asset_id, Finding.severity, Finding.evidence[AFFECTED_KEY]
        ).where(Finding.investigation_id == investigation.id)
    )
    findings = [FindingRow(i, a, s, _strings(affected)) for i, a, s, affected in finding_rows]
    legacy = [f.id for f in findings if f.affected is None]
    if legacy:
        statement = select(Finding.id, Finding.evidence).where(Finding.id.in_(legacy))
        evidence: dict[uuid.UUID, dict[str, Any]] = {
            finding_id: payload for finding_id, payload in await session.execute(statement)
        }
        findings = [
            FindingRow(f.id, f.asset_id, f.severity, None, evidence[f.id])
            if f.affected is None
            else f
            for f in findings
        ]
    return GraphInput(
        domain=investigation.domain,
        registrable_domain=investigation.registrable_domain,
        assets=assets,
        relations=relations,
        findings=findings,
    )


def _strings(value: Any) -> list[str] | None:
    if not isinstance(value, list):
        return None
    return [v for v in value if isinstance(v, str)]
