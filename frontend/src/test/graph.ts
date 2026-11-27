/** A small footprint graph of example.com, shaped like the API response. */
import type { Finding, Graph, GraphNode } from "@/lib/api/types";

export const ROOT = "00000000-0000-0000-0000-000000000001";
export const WWW = "00000000-0000-0000-0000-000000000002";
export const SHOP = "00000000-0000-0000-0000-000000000003";
export const IP = "00000000-0000-0000-0000-000000000004";
export const CERT = "00000000-0000-0000-0000-000000000005";
export const EXTERNAL = "00000000-0000-0000-0000-000000000006";
export const OLD = "00000000-0000-0000-0000-000000000007";
export const HIGH = "00000000-0000-0000-0000-0000000000a1";
export const LOW = "00000000-0000-0000-0000-0000000000a2";
export const CRITICAL = "00000000-0000-0000-0000-0000000000a3";
export const TXT = "00000000-0000-0000-0000-000000000008";
export const MX_GROUP = "g:mx:google";
export const GROUP_KEY = "pattern:node#.example.com";

const node = (
  overrides: Partial<GraphNode> & Pick<GraphNode, "id" | "kind" | "label">,
): GraphNode => ({
  confidence: "high",
  root: false,
  severity: null,
  finding_count: 0,
  finding_ids: [],
  badges: [],
  facts: {},
  group: null,
  member_of: null,
  ...overrides,
});

export const graphNodes: GraphNode[] = [
  node({
    id: ROOT,
    kind: "domain",
    label: "example.com",
    root: true,
    severity: "low",
    finding_count: 1,
    finding_ids: [LOW],
  }),
  node({
    id: WWW,
    kind: "subdomain",
    label: "www.example.com",
    severity: "high",
    finding_count: 2,
    finding_ids: [LOW, HIGH],
    facts: { status: "resolved", tls: "ok", tls_problems: ["expiring"], http: 200 },
  }),
  node({
    id: SHOP,
    kind: "subdomain",
    label: "shop.example.com",
    severity: "critical",
    finding_count: 1,
    finding_ids: [CRITICAL],
    badges: ["takeover"],
    facts: { status: "resolved", takeover: { state: "claimable", service: "Azure" } },
  }),
  node({
    id: IP,
    kind: "ip",
    label: "192.0.2.10",
    facts: { asn: 64500, organization: "Example Net", ports: [80, 443] },
  }),
  node({
    id: CERT,
    kind: "cert",
    label: "ab".repeat(32),
    facts: {
      subject_cn: "*.example.com",
      hosts: 2,
      wildcard: true,
      validity: "problems",
      problems: ["expiring"],
    },
  }),
  node({
    id: EXTERNAL,
    kind: "external",
    label: "gone-shop.azurewebsites.net",
    badges: ["takeover_chain"],
  }),
  node({
    id: OLD,
    kind: "subdomain",
    label: "old.example.com",
    confidence: "low",
    badges: ["archive"],
  }),
  node({
    id: `g:${GROUP_KEY}`,
    kind: "group",
    label: "node#.example.com",
    group: {
      key: GROUP_KEY,
      kind: "pattern",
      size: 9844,
      hidden: 9544,
      sample: ["node300.example.com", "node301.example.com", "node302.example.com"],
    },
  }),
  node({ id: "member-1", kind: "subdomain", label: "node1.example.com", member_of: GROUP_KEY }),
  node({ id: TXT, kind: "txt", label: "v=spf1 -all", facts: { value: "v=spf1 -all" } }),
  node({
    id: MX_GROUP,
    kind: "group",
    label: "Google",
    group: { key: "mx:google", kind: "mx", size: 5, hidden: 5, sample: ["aspmx.l.google.com"] },
  }),
];

export const graphFixture: Graph = {
  root_id: ROOT,
  nodes: graphNodes,
  edges: [
    {
      id: "e1",
      source: ROOT,
      target: WWW,
      type: "has_subdomain",
      reversed: false,
      count: 1,
      highlight: null,
    },
    {
      id: "e2",
      source: ROOT,
      target: SHOP,
      type: "has_subdomain",
      reversed: false,
      count: 1,
      highlight: null,
    },
    {
      id: "e3",
      source: WWW,
      target: IP,
      type: "resolves_to",
      reversed: false,
      count: 1,
      highlight: null,
    },
    {
      id: "e4",
      source: WWW,
      target: CERT,
      type: "issued_for",
      reversed: true,
      count: 1,
      highlight: null,
    },
    {
      id: "e5",
      source: SHOP,
      target: EXTERNAL,
      type: "cname_to",
      reversed: false,
      count: 1,
      highlight: "takeover",
    },
    {
      id: "e6",
      source: ROOT,
      target: OLD,
      type: "has_subdomain",
      reversed: false,
      count: 1,
      highlight: null,
    },
    {
      id: "e7",
      source: ROOT,
      target: `g:${GROUP_KEY}`,
      type: "has_subdomain",
      reversed: false,
      count: 9544,
      highlight: null,
    },
    {
      id: "e8",
      source: ROOT,
      target: "member-1",
      type: "has_subdomain",
      reversed: false,
      count: 1,
      highlight: null,
    },
  ],
  stats: {
    assets: 9860,
    relations: 9900,
    nodes: 9,
    edges: 8,
    grouped: 9544,
    hidden: { low_confidence: 104, type_filter: 0, without_findings: 0, isolated: 0 },
    took_ms: 12,
  },
  grouping: { applied: ["pattern", "mx"], auto_large: true, limited: false, risky_kept: 2 },
  finding_links: "matched",
};

const finding = (id: string, severity: Finding["severity"], title: string): Finding => ({
  id,
  asset_id: ROOT,
  rule_id: "TEST-001",
  category: "web",
  severity,
  confidence: "high",
  title_tr: `${title} (tr)`,
  title_en: `${title} (en)`,
  evidence: {},
  explanation_tr: "",
  explanation_en: "",
  remediation_tr: "",
  remediation_en: "",
});

export const graphFindings: Finding[] = [
  finding(LOW, "low", "Missing CAA"),
  finding(HIGH, "high", "HTTPS silent"),
  finding(CRITICAL, "critical", "Takeover candidate"),
];
