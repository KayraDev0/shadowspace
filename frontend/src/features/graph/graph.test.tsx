/** Server-renders the graph page parts (no DOM needed; the Cytoscape canvas is not involved). */
import type { ReactElement } from "react";
import { renderToString } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { afterAll, describe, expect, it } from "vitest";

import i18n from "@/i18n";
import { tr } from "@/i18n/tr";
import type { Graph, GraphNode } from "@/lib/api/types";
import { GROUP_KEY, HIGH, LOW, WWW, graphFindings, graphFixture, graphNodes } from "@/test/graph";

import { GraphFilters } from "./GraphFilters";
import { GraphList } from "./GraphList";
import { GraphNotices } from "./GraphNotices";
import { Legend } from "./Legend";
import { DEFAULT_FILTERS, NODE_KINDS, degree, nodeFindings } from "./model";
import { NodePanel } from "./NodePanel";

const RAW_KEY = new RegExp(`>(${Object.keys(tr).join("|")})\\.\\w+`);
const render = (element: ReactElement) =>
  renderToString(<MemoryRouter>{element}</MemoryRouter>).replace(/<!-- -->/g, "");
const byId = (id: string) => graphNodes.find((node) => node.id === id)!;
const noop = () => undefined;

function panel(node: GraphNode) {
  return render(
    <NodePanel
      node={node}
      investigationId="inv"
      findings={nodeFindings(node, graphFindings)}
      connections={3}
      onClose={noop}
      onToggleGroup={noop}
    />,
  );
}

afterAll(() => i18n.changeLanguage("tr"));

describe.each(["tr", "en"])("graph components in %s", (language) => {
  it("legend names every kind, severity and mark", async () => {
    await i18n.changeLanguage(language);
    const html = render(<Legend kinds={NODE_KINDS} />);
    for (const kind of NODE_KINDS) expect(html).toContain(i18n.t(`graph.kind.${kind}`));
    for (const severity of ["critical", "high", "medium", "low", "info"])
      expect(html).toContain(i18n.t(`severity.${severity}`));
    expect(html).toContain(i18n.t("graph.legend.takeover"));
    expect(html).not.toMatch(RAW_KEY);
  });

  it("side panel lists facts, findings by severity with links, and related pages", async () => {
    await i18n.changeLanguage(language);
    const html = panel(byId(WWW));
    const high = html.indexOf(`#finding-${HIGH}`);
    const low = html.indexOf(`#finding-${LOW}`);
    expect(high).toBeGreaterThan(0);
    expect(low).toBeGreaterThan(high);
    expect(html).toContain("/investigations/inv/findings#finding-");
    expect(html).toContain(i18n.t("tlsState.ok"));
    expect(html).toContain(i18n.t("tlsProblem.expiring"));
    expect(html).toContain('href="/investigations/inv/ssl"');
    expect(html).not.toMatch(RAW_KEY);
  });

  it("side panel of a group shows its size and opens it; a member collapses it", async () => {
    await i18n.changeLanguage(language);
    const group = panel(byId(`g:${GROUP_KEY}`));
    expect(group).toContain(i18n.t("graph.panel.size", { total: (9844).toLocaleString(language) }));
    expect(group).toContain(i18n.t("graph.panel.expand"));
    expect(group).toContain("node300.example.com");
    expect(panel(byId("member-1"))).toContain(i18n.t("graph.panel.collapse"));
  });

  it("filters mark the active choices", async () => {
    await i18n.changeLanguage(language);
    const html = render(
      <GraphFilters
        filters={{ ...DEFAULT_FILTERS, hiddenKinds: new Set(["domain"]) }}
        onFilters={noop}
        kinds={["domain", "ip"]}
        withFindings
        onWithFindings={noop}
        showChanges={false}
        onShowChanges={noop}
        archive={false}
        onArchive={noop}
        groupIp={false}
        onGroupIp={noop}
      />,
    );
    const chip = (pressed: boolean, kind: string) =>
      new RegExp(`aria-pressed="${pressed}"[^>]*>${i18n.t(`graph.kind.${kind}`)}<`);
    expect(html).toMatch(chip(true, "ip"));
    expect(html).toMatch(chip(false, "domain"));
    expect(html).toContain(i18n.t("graph.onlyFindings"));
    expect(html).toContain(i18n.t("graph.clear"));
    expect(html).not.toMatch(RAW_KEY);
  });

  it("list view shows the same nodes", async () => {
    await i18n.changeLanguage(language);
    const html = render(
      <GraphList
        nodes={graphNodes}
        degrees={degree(graphFixture.edges)}
        selectedId={null}
        onSelect={noop}
        name={(node) => node.label}
      />,
    );
    for (const node of graphNodes) expect(html).toContain(node.label);
    expect(html).toContain(i18n.t("graph.list.connections"));
  });

  it("notices say when findings were matched by name and how much of a group is shown", async () => {
    await i18n.changeLanguage(language);
    const members = Array.from({ length: 299 }, (_, index) => ({
      ...byId("member-1"),
      id: `member-extra-${index}`,
    }));
    const opened: Graph = { ...graphFixture, nodes: [...graphNodes, ...members] };
    const html = render(
      <GraphNotices
        graph={opened}
        expand={[GROUP_KEY]}
        archive={false}
        onShowArchive={noop}
        onCollapse={noop}
        filteredOut={0}
        crowded={[{ id: "ip", label: "192.0.2.10", hosts: 78 }]}
        onGroupIp={noop}
      />,
    );
    expect(html).toContain(i18n.t("graph.notice.legacy"));
    expect(html).toContain(
      i18n
        .t("graph.notice.crowded", { address: "192.0.2.10", total: "78" })
        .replace(/'/g, "&#x27;"),
    );
    expect(html).toContain(i18n.t("graph.notice.riskyKept", { total: "2" }));
    const shown = `300/${(9844).toLocaleString(language)}`;
    expect(html).toContain(shown);
    expect(html).toContain(i18n.t("graph.notice.hiddenArchive", { total: "104" }));
    expect(html).not.toMatch(RAW_KEY);
  });
});

it("asks for a rescan in the words agreed for older scans", async () => {
  await i18n.changeLanguage("tr");
  expect(i18n.t("graph.notice.legacy")).toBe(
    "Eski tarama: bulgular ada göre eşleştirildi, yeniden tarayın.",
  );
});
