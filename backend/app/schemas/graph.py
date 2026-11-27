"""Response of `GET /api/investigations/{id}/graph`: slim nodes and edges, ready to draw."""

import uuid
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field

from app.models.enums import Confidence, Severity


class NodeKind(StrEnum):
    """Asset types, plus out-of-scope CNAME targets and groups of assets."""

    DOMAIN = "domain"
    SUBDOMAIN = "subdomain"
    IP = "ip"
    CERT = "cert"
    MX = "mx"
    NS = "ns"
    ASN = "asn"
    TECHNOLOGY = "technology"
    TXT = "txt"
    EXTERNAL = "external"
    GROUP = "group"


class GroupKind(StrEnum):
    PATTERN = "pattern"  # numbered names: `wowmoarhost#.example.com`
    IP = "ip"  # names resolving to the same addresses
    ASN = "asn"  # addresses announced by the same network
    MX = "mx"  # mail servers of one provider (label: the provider)
    NS = "ns"  # name servers of one provider
    REST = "rest"  # names beyond the node limit


class GroupMode(StrEnum):
    AUTO = "auto"  # patterns and DNS providers always; ip and asn when the graph is large
    NONE = "none"
    PATTERN = "pattern"
    IP = "ip"
    ASN = "asn"
    DNS = "dns"  # MX and NS records by provider


class FindingLinks(StrEnum):
    """How findings were placed on nodes."""

    STORED = "stored"  # from the stored `affected_asset_ids`
    MATCHED = "matched"  # older scans: names in the evidence matched to assets
    MIXED = "mixed"
    NONE = "none"  # no findings


class GraphGroup(BaseModel):
    key: str
    kind: GroupKind
    size: int  # all members
    hidden: int  # members inside this node (not drawn on their own)
    sample: list[str]
    # With `changes=true`: hidden members new or changed since the compared scan.
    changes: dict[str, int] = Field(default_factory=dict)


class GraphNode(BaseModel):
    id: str
    kind: NodeKind
    label: str
    confidence: Confidence
    root: bool = False
    severity: Severity | None = None
    finding_count: int = 0
    finding_ids: list[uuid.UUID] = Field(default_factory=list)
    badges: list[str] = Field(default_factory=list)
    facts: dict[str, Any] = Field(default_factory=dict)
    group: GraphGroup | None = None
    # Key of the expanded group this node was drawn out of, so it can be collapsed again.
    member_of: str | None = None
    # With `changes=true`: "new" or "changed" since the compared scan.
    change: str | None = None


class GraphEdge(BaseModel):
    id: str
    source: str
    target: str
    type: str
    # Stored the other way round (`mx_of`, `ns_of`, `txt_of`, `issued_for`).
    reversed: bool = False
    # Assets behind this edge when it joins groups.
    count: int = 1
    highlight: str | None = None


class HiddenCounts(BaseModel):
    low_confidence: int = 0
    type_filter: int = 0
    without_findings: int = 0
    isolated: int = 0


class GraphStats(BaseModel):
    assets: int
    relations: int
    nodes: int
    edges: int
    grouped: int  # assets drawn inside a group node
    hidden: HiddenCounts
    took_ms: int


class GraphGrouping(BaseModel):
    applied: list[GroupKind]
    # True when ip/asn grouping was switched on because the graph was large.
    auto_large: bool
    # Node limit reached: the remaining names wait in a `rest` group ("partial coverage").
    limited: bool
    # Hosts with findings or takeover candidates left out of an address group (never grouped).
    risky_kept: int = 0


class GraphOut(BaseModel):
    root_id: str | None
    nodes: list[GraphNode]
    edges: list[GraphEdge]
    stats: GraphStats
    grouping: GraphGrouping
    finding_links: FindingLinks
