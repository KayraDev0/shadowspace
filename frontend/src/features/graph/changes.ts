/** "Show changes" on the graph: rings for new and changed assets, ghosts for gone ones. */
import type { DiffOut, Graph, GraphEdge, GraphNode } from "@/lib/api/types";

import { GRAPH_COLORS, NODE_KINDS } from "./model";

export type NodeChange = "new" | "changed" | "gone";

export const CHANGE_HEX: Record<NodeChange, string> = {
  new: "#34d399",
  changed: "#facc15",
  gone: GRAPH_COLORS.neutralBorder,
};

export const GONE_PREFIX = "gone:";
/** Ghosts beyond this would crowd the layout; the Changes tab lists all of them. */
export const MAX_GONE = 100;

export interface GraphWithChanges {
  graph: Graph;
  changes: Map<string, NodeChange>;
  goneHidden: number;
}

/**
 * Marks come from the server (`changes=true` on the graph request): nodes carry `change`,
 * groups count what changed among their hidden members, so a closed group still shows it.
 * Gone assets are not in this scan's graph; they come from the diff as unlinked ghost nodes
 * next to the scanned domain. Assets that could not be compared stay unmarked.
 */
export function withChanges(graph: Graph, diff: DiffOut | undefined): GraphWithChanges {
  const changes = new Map<string, NodeChange>();
  for (const node of graph.nodes) {
    const inside = node.group?.changes ?? {};
    const change =
      node.change === "new" || inside.new
        ? "new"
        : node.change === "changed" || inside.changed
          ? "changed"
          : undefined;
    if (change) changes.set(node.id, change);
  }
  const gone: GraphNode[] = [];
  let goneHidden = 0;
  for (const asset of diff?.assets ?? []) {
    if (!asset.comparable || asset.change !== "gone") continue;
    if (!(NODE_KINDS as readonly string[]).includes(asset.type)) continue;
    if (gone.length >= MAX_GONE) {
      goneHidden += 1;
      continue;
    }
    const id = `${GONE_PREFIX}${asset.type}:${asset.value}`;
    gone.push({
      id,
      kind: asset.type as GraphNode["kind"],
      label: asset.value,
      confidence: "high",
      root: false,
      finding_count: 0,
      badges: ["gone"],
    });
    changes.set(id, "gone");
  }
  if (!gone.length) return { graph, changes, goneHidden };
  const edges: GraphEdge[] = graph.root_id
    ? gone.map((node) => ({
        id: `${node.id}>edge`,
        source: graph.root_id ?? "",
        target: node.id,
        type: "gone",
        reversed: false,
        count: 1,
        highlight: null,
      }))
    : [];
  return {
    graph: { ...graph, nodes: [...graph.nodes, ...gone], edges: [...graph.edges, ...edges] },
    changes,
    goneHidden,
  };
}

/** "+3 new · 1 changed" under a group's label; empty when nothing inside changed. */
export function groupChangeBadge(
  node: GraphNode,
  t: (
    key: "graph.changeBadge.new" | "graph.changeBadge.changed",
    options: { count: string },
  ) => string,
  number: (value: number) => string,
): string {
  const inside = node.group?.changes ?? {};
  return [
    inside.new ? t("graph.changeBadge.new", { count: number(inside.new) }) : "",
    inside.changed ? t("graph.changeBadge.changed", { count: number(inside.changed) }) : "",
  ]
    .filter(Boolean)
    .join(" · ");
}
