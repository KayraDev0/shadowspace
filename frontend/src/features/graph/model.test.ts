import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import type { Severity } from "@/lib/api/types";
import { SEVERITIES } from "@/lib/severity";
import {
  CERT,
  EXTERNAL,
  GROUP_KEY,
  HIGH,
  IP,
  LOW,
  OLD,
  MX_GROUP,
  ROOT,
  TXT,
  SHOP,
  WWW,
  graphFindings,
  graphFixture,
  graphNodes,
} from "@/test/graph";

import {
  DEFAULT_FILTERS,
  crowdedAddresses,
  filterKind,
  labelledByDefault,
  KIND_SHAPE,
  NODE_KINDS,
  SEVERITY_HEX,
  SHAPE_PATH,
  degree,
  expansions,
  groupCaption,
  isArchive,
  keyboardOrder,
  neighbourIds,
  nodeFindings,
  relatedSections,
  visibleIds,
} from "./model";

const css = readFileSync(new URL("../../index.css", import.meta.url), "utf8");
const byId = (id: string) => graphNodes.find((node) => node.id === id)!;

describe("graph model", () => {
  it("uses the severity tokens of the stylesheet", () => {
    for (const severity of SEVERITIES) {
      const token = new RegExp(`--color-severity-${severity}:\\s*(#[0-9a-f]{6})`).exec(css)?.[1];
      expect(SEVERITY_HEX[severity as Severity]).toBe(token);
    }
  });

  it("gives every kind a shape the legend can draw", () => {
    for (const kind of NODE_KINDS) expect(SHAPE_PATH[KIND_SHAPE[kind]]).toMatch(/^M/);
    // Shapes tell kinds apart (external targets share the circle but are dashed).
    const shapes = NODE_KINDS.filter((kind) => kind !== "external").map((kind) => KIND_SHAPE[kind]);
    expect(new Set(shapes).size).toBe(shapes.length);
  });

  it("filters by search, kind and severity but keeps the scanned domain", () => {
    // TXT records are hidden until asked for.
    const shown = visibleIds(graphFixture, DEFAULT_FILTERS);
    expect(shown.size).toBe(graphNodes.length - 1);
    expect(shown.has(TXT)).toBe(false);
    expect(visibleIds(graphFixture, { ...DEFAULT_FILTERS, hiddenKinds: new Set() }).has(TXT)).toBe(
      true,
    );
    // Hiding a kind hides its groups too (the Google MX group goes with mail servers).
    const noMail = visibleIds(graphFixture, { ...DEFAULT_FILTERS, hiddenKinds: new Set(["mx"]) });
    expect(noMail.has(MX_GROUP)).toBe(false);
    expect(filterKind(graphNodes.find((node) => node.id === `g:${GROUP_KEY}`)!)).toBe("subdomain");
    const severe = visibleIds(graphFixture, {
      ...DEFAULT_FILTERS,
      severities: new Set<Severity>(["critical", "high"]),
    });
    expect([...severe].sort()).toEqual([ROOT, WWW, SHOP].sort());
    // Group members named in the sample are found too.
    const search = visibleIds(graphFixture, { ...DEFAULT_FILTERS, search: "NODE301" });
    expect(search.has(`g:${GROUP_KEY}`)).toBe(true);
    expect(search.has(WWW)).toBe(false);
  });

  it("finds neighbours and degrees", () => {
    expect([...neighbourIds(graphFixture.edges, WWW)].sort()).toEqual([ROOT, WWW, IP, CERT].sort());
    expect(degree(graphFixture.edges).get(ROOT)).toBe(5);
  });

  it("reports how much of an opened group is drawn", () => {
    expect(expansions(graphFixture, [GROUP_KEY, "pattern:gone"])).toEqual([
      { key: GROUP_KEY, label: "node#.example.com", shown: 1, total: 9844 },
    ]);
  });

  it("labels the domain, nodes with findings, addresses and groups by default", () => {
    const labelled = graphNodes.filter(labelledByDefault).map((node) => node.id);
    expect(labelled).toEqual(expect.arrayContaining([ROOT, WWW, SHOP, IP, MX_GROUP]));
    expect(labelled).not.toContain(OLD);
    expect(labelled).not.toContain(CERT);
  });

  it("finds addresses with more than 20 names", () => {
    const crowdedGraph = {
      ...graphFixture,
      edges: [
        ...graphFixture.edges,
        {
          id: "many",
          source: `g:${GROUP_KEY}`,
          target: IP,
          type: "resolves_to",
          reversed: false,
          count: 25,
        },
      ],
    };
    expect(crowdedAddresses(crowdedGraph)).toEqual([{ id: IP, label: "192.0.2.10", hosts: 26 }]);
    expect(crowdedAddresses(graphFixture)).toEqual([]);
  });

  it("captions groups and marks archive names", () => {
    expect(groupCaption(byId(MX_GROUP), String)).toBe("Google MX · 5");
    expect(groupCaption(byId(`g:${GROUP_KEY}`), (value) => value.toLocaleString("tr"))).toBe(
      "node#.example.com · 9.544",
    );
    expect(isArchive(byId(OLD))).toBe(true);
    expect(isArchive(byId(WWW))).toBe(false);
  });

  it("orders a node's findings by severity", () => {
    expect(nodeFindings(byId(WWW), graphFindings).map((finding) => finding.id)).toEqual([
      HIGH,
      LOW,
    ]);
  });

  it("links nodes to the pages holding more about them", () => {
    expect(relatedSections(byId(ROOT))).toEqual(["domain", "dns", "ssl", "web"]);
    expect(relatedSections(byId(WWW))).toEqual(["subdomains", "ssl", "web"]);
    expect(relatedSections(byId(IP))).toEqual(["exposure"]);
    expect(relatedSections(byId(CERT))).toEqual(["ssl"]);
    expect(relatedSections(byId(EXTERNAL))).toEqual(["subdomains"]);
  });

  it("walks the keyboard from the domain to the most severe nodes", () => {
    expect(
      keyboardOrder(graphNodes)
        .slice(0, 3)
        .map((node) => node.id),
    ).toEqual([ROOT, SHOP, WWW]);
  });
});
