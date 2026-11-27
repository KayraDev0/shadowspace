import { describe, expect, it } from "vitest";

import type { Graph, GraphNode } from "@/lib/api/types";
import { diffFixture } from "@/test/diff";

import { GONE_PREFIX, MAX_GONE, groupChangeBadge, withChanges } from "./changes";

const node = (id: string, kind: GraphNode["kind"], label: string, root = false): GraphNode => ({
  id,
  kind,
  label,
  root,
  confidence: "high",
  finding_count: 0,
});

const graph: Graph = {
  root_id: "root",
  nodes: [
    node("root", "domain", "example.com", true),
    { ...node("added", "subdomain", "added.example.com"), change: "new" },
    { ...node("www", "subdomain", "www.example.com"), change: "changed" },
    {
      ...node("g:pattern:node#.example.com", "group", "node#.example.com"),
      group: {
        key: "pattern:node#.example.com",
        kind: "pattern",
        size: 30,
        hidden: 30,
        sample: [],
        changes: { new: 3, changed: 1 },
      },
    },
    {
      ...node("g:rest", "group", ""),
      group: { key: "rest", kind: "rest", size: 5, hidden: 5, sample: [], changes: { changed: 2 } },
    },
  ],
  edges: [],
  stats: {
    assets: 3,
    relations: 0,
    nodes: 3,
    edges: 0,
    grouped: 0,
    hidden: { low_confidence: 0, type_filter: 0, without_findings: 0, isolated: 0 },
    took_ms: 1,
  },
  grouping: { applied: [], auto_large: false, limited: false, risky_kept: 0 },
  finding_links: "stored",
};

describe("graph changes", () => {
  it("rings new and changed nodes and adds comparable gone assets as ghosts", () => {
    const { graph: marked, changes } = withChanges(graph, diffFixture);
    expect(changes.get("added")).toBe("new");
    expect(changes.get("www")).toBe("changed");
    // Closed groups: ringed by what changed inside, "new" first.
    expect(changes.get("g:pattern:node#.example.com")).toBe("new");
    expect(changes.get("g:rest")).toBe("changed");
    const ghosts = marked.nodes.filter((item) => item.id.startsWith(GONE_PREFIX));
    expect(ghosts.map((item) => item.label)).toEqual(["gone.example.com"]);
    // Not comparable: never drawn as gone.
    expect(marked.nodes.some((item) => item.label === "unseen.example.com")).toBe(false);
    expect(marked.edges).toEqual([expect.objectContaining({ source: "root", type: "gone" })]);
  });

  it("adds no ghosts without a diff", () => {
    const result = withChanges(graph, undefined);
    expect(result.graph).toBe(graph);
    expect(result.changes.has("added")).toBe(true);
  });

  it("labels a group with the changes inside it", () => {
    const t = (key: string, { count }: { count: string }) =>
      key.endsWith("new") ? `+${count} new` : `${count} changed`;
    const group = graph.nodes.find((item) => item.id === "g:pattern:node#.example.com")!;
    expect(groupChangeBadge(group, t, String)).toBe("+3 new · 1 changed");
    expect(groupChangeBadge(graph.nodes[0]!, t, String)).toBe("");
  });

  it("caps the number of ghosts", () => {
    const assets = Array.from({ length: MAX_GONE + 5 }, (_, index) => ({
      type: "subdomain",
      value: `old${index}.example.com`,
      change: "gone" as const,
      comparable: true,
    }));
    const result = withChanges(graph, { ...diffFixture, assets });
    expect(result.goneHidden).toBe(5);
  });
});
