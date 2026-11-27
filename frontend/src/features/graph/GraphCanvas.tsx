/**
 * The Cytoscape canvas. Loaded lazily by the graph page only, so Cytoscape and fcose never
 * reach the first-load bundle. Everything else about the page lives outside this file.
 */
import cytoscape, {
  type Core,
  type ElementDefinition,
  type EventObject,
  type NodeSingular,
} from "cytoscape";
import fcose from "cytoscape-fcose";
import { forwardRef, useEffect, useImperativeHandle, useRef } from "react";

import type { Graph, GraphNode } from "@/lib/api/types";

import { CHANGE_HEX, GONE_PREFIX, type NodeChange } from "./changes";
import {
  GRAPH_COLORS,
  KIND_SHAPE,
  type GraphColors,
  SEVERITY_HEX,
  isArchive,
  isTakeover,
  labelledByDefault,
  neighbourIds,
} from "./model";

cytoscape.use(fcose);

export interface GraphCanvasHandle {
  zoomIn(): void;
  zoomOut(): void;
  fit(): void;
  relayout(): void;
  focus(id: string): void;
  /** The whole graph as PNG on the dark background (2× scale). */
  png(): Promise<Blob>;
}

export interface CanvasText {
  label: (node: GraphNode) => string;
  edge: (type: string) => string;
  takeover: string;
  description: string;
}

interface Props {
  graph: Graph;
  visible: ReadonlySet<string>;
  selectedId: string | null;
  text: CanvasText;
  onSelect: (id: string | null) => void;
  onToggleGroup: (node: GraphNode) => void;
  onLayout: (running: boolean) => void;
  /** Change rings ("show changes"); absent or empty draws none. */
  changes?: ReadonlyMap<string, NodeChange>;
  /** Fixed for the canvas's lifetime; the report draws on white. */
  colors?: GraphColors;
}

// Room around the outermost labels when fitting.
const FIT_PADDING = 48;
const ZOOM_STEP = 1.3;
// Above this many nodes the viewport is cached while panning and edges hide while moving.
const LARGE = 500;

const buildStyle = (c: GraphColors): NonNullable<cytoscape.CytoscapeOptions["style"]> => [
  {
    selector: "node",
    style: {
      shape: "data(shape)" as never,
      width: 18,
      height: 18,
      "background-color": "data(fill)",
      "background-opacity": "data(fillOpacity)" as never,
      "border-width": 2,
      "border-color": "data(border)",
      label: "data(label)",
      color: c.label,
      "font-family": "Inter, ui-sans-serif, system-ui, sans-serif",
      "font-size": 10,
      "text-valign": "bottom",
      "text-margin-y": 4,
      "text-wrap": "ellipsis",
      "text-max-width": "160px",
      // Plain nodes are labelled only when zoomed in (rendered ≥ 16 px, zoom ≈ 1.6).
      "min-zoomed-font-size": 16,
      // Halo: a dark, semi-transparent plate keeps labels apart from lines and each other.
      "text-background-color": c.background,
      "text-background-opacity": 0.8,
      "text-background-padding": "3px",
      "text-background-shape": "roundrectangle",
    },
  },
  { selector: "node.domain", style: { width: 26, height: 22 } },
  // The scanned domain, nodes with findings, addresses and groups are always labelled.
  { selector: "node.labelled", style: { "font-size": 12, "min-zoomed-font-size": 4 } },
  { selector: "node.ip, node.asn, node.cert", style: { width: 20, height: 20 } },
  { selector: "node.technology, node.txt", style: { width: 15, height: 15, "font-size": 9 } },
  {
    selector: "node.group",
    style: { width: 34, height: 28, "border-style": "double", "border-width": 5, "font-size": 11 },
  },
  { selector: "node.external", style: { "border-style": "dashed" } },
  {
    selector: "node.archive",
    style: {
      "background-opacity": 0.3,
      "border-opacity": 0.55,
      "border-style": "dotted",
      color: c.labelSecondary,
    },
  },
  {
    selector: "node.takeover",
    style: {
      "border-color": SEVERITY_HEX.critical,
      "border-width": 4,
      "text-wrap": "wrap",
      color: "#fb7185",
      "min-zoomed-font-size": 0,
    },
  },
  {
    selector: "node.root",
    style: {
      width: 48,
      height: 40,
      // Filled and bordered like every node; the cyan ring marks the scanned domain.
      "border-width": 3,
      "outline-width": 3,
      "outline-color": c.primary,
      "outline-offset": 3,
      "font-size": 15,
      "font-weight": 600,
      "min-zoomed-font-size": 0,
      "z-index": 20,
    },
  },
  {
    selector: "edge",
    style: {
      width: "data(width)" as never,
      "line-color": c.edge,
      "target-arrow-shape": "triangle",
      "target-arrow-color": c.edge,
      "arrow-scale": 0.6,
      "curve-style": "straight",
      // No edge labels by default: only for the selected node's edges or a hovered edge.
      label: "",
      "font-size": 8,
      color: c.labelSecondary,
      "text-rotation": "autorotate",
      "text-background-color": c.background,
      "text-background-opacity": 0.85,
    },
  },
  {
    selector: "edge.takeover",
    style: {
      "line-color": SEVERITY_HEX.critical,
      "target-arrow-color": SEVERITY_HEX.critical,
      width: 2.5,
      "z-index": 9,
    },
  },
  {
    selector: "edge.hover, edge.active",
    style: {
      label: "data(label)",
      "line-color": c.edgeActive,
      "target-arrow-color": c.edgeActive,
      "z-index": 10,
    },
  },
  // Hovered nodes and the neighbours of the selection show their label at any zoom.
  { selector: "node.hover, node.near", style: { "min-zoomed-font-size": 0, "z-index": 25 } },
  { selector: ".faded", style: { opacity: 0.15 } },
  { selector: "edge.faded", style: { opacity: 0.06 } },
  {
    selector: "node.selected",
    style: {
      "border-color": c.primary,
      "border-width": 4,
      "min-zoomed-font-size": 0,
      "z-index": 30,
    },
  },
  {
    selector: "node.change-new, node.change-changed",
    style: { "outline-width": 3, "outline-offset": 3, "outline-opacity": 1 },
  },
  { selector: "node.change-new", style: { "outline-color": CHANGE_HEX.new } },
  { selector: "node.change-changed", style: { "outline-color": CHANGE_HEX.changed } },
  {
    selector: "node.change-gone",
    style: {
      "background-opacity": 0,
      "border-style": "dashed",
      "border-color": CHANGE_HEX.gone,
      opacity: 0.55,
    },
  },
  { selector: "edge.change-gone", style: { "line-style": "dashed", opacity: 0.35 } },
  { selector: ".hidden", style: { display: "none" } },
];

function nodeData(node: GraphNode, text: CanvasText, c: GraphColors): ElementDefinition {
  const classes: string[] = [node.kind];
  if (node.root) classes.push("root");
  if (isArchive(node)) classes.push("archive");
  if (isTakeover(node)) classes.push("takeover");
  if (labelledByDefault(node)) classes.push("labelled");
  const label = isTakeover(node) ? `${text.label(node)}\n${text.takeover}` : text.label(node);
  return {
    group: "nodes",
    data: {
      id: node.id,
      label,
      shape: KIND_SHAPE[node.kind],
      fill: node.severity ? SEVERITY_HEX[node.severity] : c.neutralFill,
      fillOpacity: node.severity ? 0.35 : 1,
      border: node.severity ? SEVERITY_HEX[node.severity] : c.neutralBorder,
    },
    classes: classes.join(" "),
  };
}

function elements(graph: Graph, text: CanvasText, c: GraphColors): ElementDefinition[] {
  return [
    ...graph.nodes.map((node) => nodeData(node, text, c)),
    ...graph.edges.map((edge): ElementDefinition => ({
      group: "edges",
      data: {
        id: edge.id,
        source: edge.source,
        target: edge.target,
        label:
          (edge.count ?? 1) > 1 ? `${text.edge(edge.type)} ×${edge.count}` : text.edge(edge.type),
        width: Math.min(5, 1 + Math.log10(edge.count ?? 1) * 1.5),
      },
      classes: edge.highlight === "takeover" ? "takeover" : "",
    })),
  ];
}

/** Label zoom of plain nodes: below it only `labelled` nodes show their label. */
const PLAIN_LABEL_ZOOM = 1.6;

/**
 * Fits the graph with room for the labels that will show, keeping the scanned domain in the
 * middle unless that would shrink the graph by more than a fifth.
 */
function fitAroundRoot(cy: Core) {
  // The container may have changed size since Cytoscape last measured it.
  cy.resize();
  const shown = cy.nodes(":visible");
  if (shown.empty()) return;
  const box = (node: NodeSingular, labels: boolean) =>
    node.boundingBox({ includeLabels: labels, includeOverlays: false });
  const extents = (labelsAll: boolean) =>
    shown.map((node) => box(node, labelsAll || node.hasClass("labelled")));
  const width = cy.width() - FIT_PADDING * 2;
  const height = cy.height() - FIT_PADDING * 2;
  const clamp = (zoom: number) => Math.max(cy.minZoom(), Math.min(cy.maxZoom(), zoom));

  const fitTo = (labelsAll: boolean) => {
    const boxes = extents(labelsAll);
    const x1 = Math.min(...boxes.map((b) => b.x1));
    const x2 = Math.max(...boxes.map((b) => b.x2));
    const y1 = Math.min(...boxes.map((b) => b.y1));
    const y2 = Math.max(...boxes.map((b) => b.y2));
    const plain = clamp(Math.min(width / Math.max(1, x2 - x1), height / Math.max(1, y2 - y1)));
    const root = cy.nodes(".root").first();
    if (root.empty()) return { zoom: plain, center: { x: (x1 + x2) / 2, y: (y1 + y2) / 2 } };
    const { x, y } = root.position();
    const dx = Math.max(1, x - x1, x2 - x);
    const dy = Math.max(1, y - y1, y2 - y);
    const centred = clamp(Math.min(width / 2 / dx, height / 2 / dy));
    return centred >= plain * 0.8
      ? { zoom: centred, center: { x, y } }
      : { zoom: plain, center: { x: (x1 + x2) / 2, y: (y1 + y2) / 2 } };
  };

  let target = fitTo(false);
  // Zoomed in far enough that every label shows: make room for all of them.
  if (target.zoom >= PLAIN_LABEL_ZOOM) target = fitTo(true);
  cy.zoom(target.zoom);
  cy.pan({
    x: cy.width() / 2 - target.center.x * target.zoom,
    y: cy.height() / 2 - target.center.y * target.zoom,
  });
}

export const GraphCanvas = forwardRef<GraphCanvasHandle, Props>(function GraphCanvas(
  {
    graph,
    visible,
    selectedId,
    text,
    onSelect,
    onToggleGroup,
    onLayout,
    changes,
    colors = GRAPH_COLORS,
  },
  ref,
) {
  const container = useRef<HTMLDivElement>(null);
  const cyRef = useRef<Core | null>(null);
  const nodes = useRef(new Map<string, GraphNode>());
  const pending = useRef<number | undefined>(undefined);
  // Until the user pans or zooms, a resized canvas is fitted again.
  const interacted = useRef(false);
  // Latest callbacks, so the Cytoscape listeners registered once never go stale.
  const handlers = useRef({ onSelect, onToggleGroup, onLayout });
  handlers.current = { onSelect, onToggleGroup, onLayout };

  const runLayout = (randomize: boolean) => {
    const cy = cyRef.current;
    if (!cy) return;
    handlers.current.onLayout(true);
    window.clearTimeout(pending.current);
    // Let the "computing layout" note paint before the synchronous layout runs.
    pending.current = window.setTimeout(() => {
      // The canvas may have been unmounted in the meantime (StrictMode mounts twice).
      if (cy.destroyed()) return;
      const root = cy.nodes(".root").first();
      const large = cy.nodes().length > LARGE;
      const crowded = cy.nodes().length > 60;
      const layout = cy.layout({
        name: "fcose",
        quality: large ? "draft" : "default",
        randomize,
        animate: false,
        fit: false,
        // Labels count as part of a node, so neighbours keep clear of them; dense stars
        // (many names on one address) get more room still.
        nodeDimensionsIncludeLabels: true,
        nodeRepulsion: () => (crowded ? 12000 : 6500),
        idealEdgeLength: () => (crowded ? 100 : 70),
        gravity: 0.3,
        numIter: large ? 1500 : 2500,
        packComponents: true,
        fixedNodeConstraint: root.empty()
          ? undefined
          : [{ nodeId: root.id(), position: { x: 0, y: 0 } }],
      } as unknown as cytoscape.LayoutOptions);
      layout.one("layoutstop", () => {
        interacted.current = false;
        fitAroundRoot(cy);
        handlers.current.onLayout(false);
      });
      layout.run();
    }, 16);
  };

  useEffect(() => {
    if (!container.current) return;
    const cy = cytoscape({
      container: container.current,
      style: buildStyle(colors),
      minZoom: 0.05,
      maxZoom: 4,
      boxSelectionEnabled: false,
      autoungrabify: false,
    });
    cyRef.current = cy;
    const element = container.current;
    const observer = new ResizeObserver(() => {
      if (interacted.current || cy.elements().empty()) cy.resize();
      else fitAroundRoot(cy);
    });
    observer.observe(element);
    const touched = () => {
      interacted.current = true;
    };
    element.addEventListener("wheel", touched, { passive: true });
    element.addEventListener("pointerdown", touched);
    cy.on("tap", "node", (event: EventObject) => handlers.current.onSelect(event.target.id()));
    cy.on("tap", (event: EventObject) => {
      if (event.target === cy) handlers.current.onSelect(null);
    });
    cy.on("dbltap", "node", (event: EventObject) => {
      const node = nodes.current.get(event.target.id());
      if (node && (node.group || node.member_of)) handlers.current.onToggleGroup(node);
    });
    cy.on("mouseover", "node, edge", (event: EventObject) => event.target.addClass("hover"));
    cy.on("mouseout", "node, edge", (event: EventObject) => event.target.removeClass("hover"));
    return () => {
      window.clearTimeout(pending.current);
      observer.disconnect();
      element.removeEventListener("wheel", touched);
      element.removeEventListener("pointerdown", touched);
      cy.destroy();
      cyRef.current = null;
    };
    // `colors` is fixed for the canvas's lifetime (see Props).
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // New graph data: keep the positions of nodes that stay, place new ones near their group.
  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;
    const first = cy.elements().empty();
    const previous = new Map(cy.nodes().map((node) => [node.id(), { ...node.position() }]));
    const groupPosition = new Map<string, { x: number; y: number }>();
    for (const node of nodes.current.values()) {
      const position = previous.get(node.id);
      if (node.group && position) groupPosition.set(node.group.key, position);
    }
    nodes.current = new Map(graph.nodes.map((node) => [node.id, node]));
    const large = graph.nodes.length > LARGE;
    cy.batch(() => {
      cy.elements().remove();
      const added = cy.add(elements(graph, text, colors));
      added.nodes().forEach((element) => {
        const node = nodes.current.get(element.id());
        const known = previous.get(element.id());
        const near = node?.member_of ? groupPosition.get(node.member_of) : undefined;
        const anchor = known ?? near;
        if (anchor) {
          const spread = known ? 0 : 60;
          element.position({
            x: anchor.x + (Math.random() - 0.5) * spread,
            y: anchor.y + (Math.random() - 0.5) * spread,
          });
        }
      });
    });
    // Private renderer options; the public API has no setter for them after creation.
    const renderer = (cy as unknown as { renderer(): Record<string, unknown> }).renderer();
    renderer.textureOnViewport = large;
    renderer.hideEdgesOnViewport = large;
    runLayout(first || previous.size === 0);
    // `text` changes only with the language; relabelling is handled below.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [graph]);

  // Language change: relabel without moving anything.
  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;
    cy.batch(() => {
      for (const definition of elements(graph, text, colors)) {
        cy.getElementById(definition.data.id ?? "").data("label", definition.data.label);
      }
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [text]);

  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;
    cy.batch(() => {
      cy.nodes().forEach((node) => {
        node.toggleClass("hidden", !visible.has(node.id()));
      });
    });
  }, [visible, graph]);

  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;
    cy.batch(() => {
      cy.elements().removeClass("faded active selected near");
      if (!selectedId) return;
      const near = neighbourIds(graph.edges, selectedId);
      cy.nodes().forEach((node) => {
        node.addClass(near.has(node.id()) ? "near" : "faded");
      });
      cy.edges().forEach((edge) => {
        const touches = edge.source().id() === selectedId || edge.target().id() === selectedId;
        edge.addClass(touches ? "active" : "faded");
      });
      cy.getElementById(selectedId).addClass("selected");
    });
  }, [selectedId, graph]);

  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;
    cy.batch(() => {
      cy.elements().removeClass("change-new change-changed change-gone");
      if (!changes?.size) return;
      for (const [id, change] of changes) cy.getElementById(id).addClass(`change-${change}`);
      cy.edges().forEach((edge) => {
        if (edge.target().id().startsWith(GONE_PREFIX)) edge.addClass("change-gone");
      });
    });
  }, [changes, graph]);

  useImperativeHandle(ref, () => ({
    zoomIn: () => zoomBy(ZOOM_STEP),
    zoomOut: () => zoomBy(1 / ZOOM_STEP),
    fit: () => cyRef.current && fitAroundRoot(cyRef.current),
    relayout: () => runLayout(true),
    focus: (id: string) => {
      const cy = cyRef.current;
      const node = cy?.getElementById(id);
      if (!cy || !node || node.empty()) return;
      const extent = cy.extent();
      const { x, y } = node.position();
      if (x < extent.x1 || x > extent.x2 || y < extent.y1 || y > extent.y2) cy.center(node);
    },
    png: async () => {
      const cy = cyRef.current;
      if (!cy) throw new Error("graph not ready");
      // The export shows the whole graph, not the dimmed view around a selection.
      const faded = cy.elements(".faded").removeClass("faded");
      try {
        return await cy.png({
          output: "blob-promise",
          bg: colors.background,
          full: true,
          scale: 2,
          maxWidth: 6000,
          maxHeight: 6000,
        });
      } finally {
        faded.addClass("faded");
      }
    },
  }));

  function zoomBy(factor: number) {
    const cy = cyRef.current;
    if (!cy) return;
    cy.zoom({
      level: cy.zoom() * factor,
      renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 },
    });
  }

  return (
    <div
      ref={container}
      role="img"
      aria-label={text.description}
      className="absolute inset-0 h-full w-full"
      data-testid="graph-canvas"
    />
  );
});

export default GraphCanvas;
