/**
 * Graph view logic without Cytoscape or the DOM: shapes, colours, client-side filters,
 * neighbourhoods, group labels and links to the other sections. Tested in model.test.ts.
 */
import type { Graph, GraphEdge, GraphNode, GroupKind, NodeKind, Severity } from "@/lib/api/types";
import { SEVERITIES } from "@/lib/severity";

export const NODE_KINDS: readonly NodeKind[] = [
  "domain",
  "subdomain",
  "ip",
  "asn",
  "cert",
  "mx",
  "ns",
  "technology",
  "txt",
  "external",
  "group",
];

/** Cytoscape shape names; the legend and the PNG draw the same outline from SHAPE_PATH. */
export type Shape =
  | "round-rectangle"
  | "ellipse"
  | "diamond"
  | "hexagon"
  | "tag"
  | "pentagon"
  | "triangle"
  | "octagon"
  | "rectangle"
  | "rhomboid"
  | "barrel";

export const KIND_SHAPE: Record<NodeKind, Shape> = {
  domain: "round-rectangle",
  subdomain: "ellipse",
  ip: "diamond",
  asn: "hexagon",
  cert: "tag",
  mx: "pentagon",
  ns: "triangle",
  // Not the octagon: next to the ASN hexagon the two were easy to mix up.
  technology: "rhomboid",
  txt: "rectangle",
  external: "ellipse",
  group: "barrel",
};

/** Outlines in a 24×24 box, for SVG (legend) and `Path2D` (PNG export). */
export const SHAPE_PATH: Record<Shape, string> = {
  "round-rectangle": "M6 3h12a4 4 0 0 1 4 4v10a4 4 0 0 1-4 4H6a4 4 0 0 1-4-4V7a4 4 0 0 1 4-4z",
  ellipse: "M12 2a10 10 0 1 0 0 20a10 10 0 1 0 0-20z",
  diamond: "M12 1l11 11l-11 11l-11-11z",
  hexagon: "M6 2.5h12l5.5 9.5l-5.5 9.5H6L0.5 12z",
  tag: "M2 4h14l6 8l-6 8H2z",
  pentagon: "M12 1.5l10.5 7.6l-4 12.4h-13l-4-12.4z",
  triangle: "M12 2l10.5 19H1.5z",
  octagon: "M7.5 1.5h9l6 6v9l-6 6h-9l-6-6v-9z",
  rectangle: "M2 5h20v14H2z",
  rhomboid: "M7 4h16l-6 16H1z",
  barrel: "M4 3h16q3 9 0 18H4q-3-9 0-18z",
};

/** Same hues as the severity tokens in index.css (checked in model.test.ts). */
export const SEVERITY_HEX: Record<Severity, string> = {
  critical: "#f43f5e",
  high: "#f97316",
  medium: "#eab308",
  low: "#3b82f6",
  info: "#71717a",
};

export interface GraphColors {
  background: string;
  surface: string;
  neutralFill: string;
  neutralBorder: string;
  edge: string;
  edgeActive: string;
  label: string;
  labelSecondary: string;
  primary: string;
}

export const GRAPH_COLORS = {
  background: "#09090b",
  surface: "#111114",
  neutralFill: "#27272a",
  neutralBorder: "#52525b",
  edge: "#3f3f46",
  edgeActive: "#a1a1aa",
  label: "#fafafa",
  labelSecondary: "#a1a1aa",
  primary: "#22d3ee",
} as const satisfies GraphColors;

/** The printed report: white paper, dark labels (AA on white). */
export const LIGHT_GRAPH_COLORS: GraphColors = {
  background: "#ffffff",
  surface: "#f4f4f5",
  neutralFill: "#e4e4e7",
  neutralBorder: "#71717a",
  edge: "#a1a1aa",
  edgeActive: "#3f3f46",
  label: "#18181b",
  labelSecondary: "#52525b",
  primary: "#0e7490",
};

export const nodeColor = (node: Pick<GraphNode, "severity">): string =>
  node.severity ? SEVERITY_HEX[node.severity] : GRAPH_COLORS.neutralBorder;

/** Faded on the canvas: names only the archive knows. */
export const isArchive = (node: GraphNode): boolean =>
  node.confidence === "low" || (node.badges ?? []).includes("archive");

export const isTakeover = (node: GraphNode): boolean => (node.badges ?? []).includes("takeover");

/** Kinds with a filter chip; a group is filtered with the kind of its members. */
export const FILTER_KINDS: readonly NodeKind[] = NODE_KINDS.filter((kind) => kind !== "group");

const GROUP_MEMBER_KIND: Record<GroupKind, NodeKind> = {
  pattern: "subdomain",
  ip: "subdomain",
  rest: "subdomain",
  asn: "ip",
  mx: "mx",
  ns: "ns",
};

export const filterKind = (node: GraphNode): NodeKind =>
  node.group ? GROUP_MEMBER_KIND[node.group.kind] : node.kind;

/** Labelled at any zoom; the rest only when zoomed in, hovered or next to the selection. */
export const labelledByDefault = (node: GraphNode): boolean =>
  Boolean(node.root || node.severity || node.kind === "ip" || node.group);

export interface GraphFilters {
  search: string;
  /** Kinds not drawn; TXT records are hidden until asked for. */
  hiddenKinds: ReadonlySet<NodeKind>;
  /** Empty: every node; otherwise nodes whose worst finding has one of these severities. */
  severities: ReadonlySet<Severity>;
}

export const DEFAULT_HIDDEN_KINDS: ReadonlySet<NodeKind> = new Set(["txt"]);

export const DEFAULT_FILTERS: GraphFilters = {
  search: "",
  hiddenKinds: DEFAULT_HIDDEN_KINDS,
  severities: new Set(),
};

export const isDefaultFilters = (filters: GraphFilters): boolean =>
  !filters.search.trim() &&
  !filters.severities.size &&
  filters.hiddenKinds.size === DEFAULT_HIDDEN_KINDS.size &&
  [...DEFAULT_HIDDEN_KINDS].every((kind) => filters.hiddenKinds.has(kind));

export function matchesSearch(node: GraphNode, search: string): boolean {
  const needle = search.trim().toLowerCase();
  if (!needle) return true;
  const haystack = [node.label, ...(node.group?.sample ?? [])];
  return haystack.some((value) => value.toLowerCase().includes(needle));
}

/** Ids of the nodes the filters keep; the scanned domain always stays as the anchor. */
export function visibleIds(graph: Graph, filters: GraphFilters): Set<string> {
  const kept = new Set<string>();
  for (const node of graph.nodes) {
    if (node.root) {
      kept.add(node.id);
      continue;
    }
    if (filters.hiddenKinds.has(filterKind(node))) continue;
    if (filters.severities.size && !(node.severity && filters.severities.has(node.severity)))
      continue;
    if (!matchesSearch(node, filters.search)) continue;
    kept.add(node.id);
  }
  return kept;
}

export function neighbourIds(edges: readonly GraphEdge[], id: string): Set<string> {
  const result = new Set<string>([id]);
  for (const edge of edges) {
    if (edge.source === id) result.add(edge.target);
    if (edge.target === id) result.add(edge.source);
  }
  return result;
}

export function degree(edges: readonly GraphEdge[]): Map<string, number> {
  const counts = new Map<string, number>();
  for (const edge of edges) {
    counts.set(edge.source, (counts.get(edge.source) ?? 0) + 1);
    counts.set(edge.target, (counts.get(edge.target) ?? 0) + 1);
  }
  return counts;
}

export interface Expansion {
  key: string;
  label: string;
  shown: number;
  total: number;
}

/** For each opened group: how many members are drawn and how many it has. */
export function expansions(graph: Graph, expand: readonly string[]): Expansion[] {
  return expand.flatMap((key) => {
    const shown = graph.nodes.filter((node) => node.member_of === key).length;
    const restNode = graph.nodes.find((node) => node.group?.key === key);
    const rest = restNode?.group;
    if (!shown && !rest) return [];
    return [
      {
        key,
        label: restNode?.label || key.slice(key.indexOf(":") + 1),
        shown,
        total: rest?.size ?? shown,
      },
    ];
  });
}

/** Sections that hold more about a node, most relevant first (paths below the investigation). */
export type Section =
  | "domain"
  | "dns"
  | "subdomains"
  | "ssl"
  | "web"
  | "technologies"
  | "exposure"
  | "email"
  | "findings";

export function relatedSections(node: GraphNode): Section[] {
  const facts = node.facts ?? {};
  switch (node.kind) {
    case "domain":
      return node.root ? ["domain", "dns", "ssl", "web"] : ["subdomains", "ssl", "web"];
    case "subdomain": {
      const sections: Section[] = ["subdomains"];
      if (facts.tls) sections.push("ssl");
      if (facts.http !== undefined) sections.push("web");
      return sections;
    }
    case "ip":
    case "asn":
      return ["exposure"];
    case "cert":
      return ["ssl"];
    case "mx":
      return ["email", "dns"];
    case "ns":
    case "txt":
      return ["dns"];
    case "technology":
      return ["technologies"];
    case "external":
    case "group":
      return ["subdomains"];
  }
}

/** Findings in severity order, most severe first; unknown ids are skipped. */
export function nodeFindings<T extends { id: string; severity: Severity }>(
  node: GraphNode,
  findings: readonly T[],
): T[] {
  const byId = new Map(findings.map((finding) => [finding.id, finding]));
  return (node.finding_ids ?? [])
    .map((id) => byId.get(id))
    .filter((finding): finding is T => finding !== undefined)
    .sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity));
}

/** Keyboard order: the scanned domain, then the most severe, then by name. */
export function keyboardOrder(nodes: readonly GraphNode[]): GraphNode[] {
  const rank = (node: GraphNode) =>
    node.root ? -1 : node.severity ? SEVERITIES.indexOf(node.severity) : SEVERITIES.length;
  return [...nodes].sort((a, b) => rank(a) - rank(b) || a.label.localeCompare(b.label));
}

/**
 * Text drawn on a group node: `node#.example.com · 9.844`, `Google MX · 5`, or `9.844` for
 * the rest group.
 */
export function groupCaption(node: GraphNode, number: (value: number) => string): string {
  const hidden = number(node.group?.hidden ?? 0);
  const kind = node.group?.kind;
  const label = kind === "mx" || kind === "ns" ? `${node.label} ${kind.toUpperCase()}` : node.label;
  return label ? `${label} · ${hidden}` : hidden;
}

export interface CrowdedAddress {
  id: string;
  label: string;
  hosts: number;
}

/** Addresses with more than `limit` names resolving to them, most crowded first. */
export function crowdedAddresses(graph: Graph, limit = 20): CrowdedAddress[] {
  const hosts = new Map<string, number>();
  for (const edge of graph.edges) {
    if (edge.type === "resolves_to")
      hosts.set(edge.target, (hosts.get(edge.target) ?? 0) + (edge.count ?? 1));
  }
  return graph.nodes
    .filter((node) => node.kind === "ip" && (hosts.get(node.id) ?? 0) > limit)
    .map((node) => ({ id: node.id, label: node.label, hosts: hosts.get(node.id) ?? 0 }))
    .sort((a, b) => b.hosts - a.hosts);
}
