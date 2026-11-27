import {
  Download,
  LayoutGrid,
  List,
  Maximize,
  RefreshCw,
  Share2,
  ZoomIn,
  ZoomOut,
} from "lucide-react";
import { lazy, Suspense, useCallback, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { useSearchParams } from "react-router-dom";

import { EmptyState, ErrorState } from "@/components/shared/layout";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { useCurrentInvestigation } from "@/features/investigations/context";
import { useLanguage } from "@/i18n";
import { ApiError } from "@/lib/api/client";
import { useDiff, useFindings, useGraph } from "@/lib/api/hooks";
import type { GraphNode } from "@/lib/api/types";
import { formatNumber, formatShortDateTime, shortId } from "@/lib/format";
import { cn } from "@/lib/utils";

import { groupChangeBadge, withChanges } from "./changes";
import { composePng, download } from "./exportPng";
import type { CanvasText, GraphCanvasHandle } from "./GraphCanvas";
import { GraphFilters } from "./GraphFilters";
import { GraphList } from "./GraphList";
import { GraphNotices } from "./GraphNotices";
import { Legend, legendSpec } from "./Legend";
import {
  DEFAULT_FILTERS,
  FILTER_KINDS,
  NODE_KINDS,
  crowdedAddresses,
  filterKind,
  degree,
  groupCaption,
  keyboardOrder,
  nodeFindings,
  visibleIds,
  type GraphFilters as Filters,
} from "./model";
import { NodePanel } from "./NodePanel";

// Cytoscape and fcose come with the canvas only, never with the first load.
const GraphCanvas = lazy(() => import("./GraphCanvas"));

function ToolButton({
  label,
  onClick,
  disabled,
  children,
}: {
  label: string;
  onClick: () => void;
  disabled?: boolean;
  children: React.ReactNode;
}) {
  return (
    <Button
      variant="ghost"
      size="sm"
      onClick={onClick}
      disabled={disabled}
      aria-label={label}
      title={label}
      className="size-8 p-0"
    >
      {children}
    </Button>
  );
}

export default function GraphTab() {
  const { t } = useTranslation();
  const language = useLanguage();
  const { investigation } = useCurrentInvestigation();
  const [params, setParams] = useSearchParams();
  const view = params.get("view") === "list" ? "list" : "graph";
  const showChanges = params.get("changes") === "1";
  const [archive, setArchive] = useState(false);
  const [withFindings, setWithFindings] = useState(false);
  const [expand, setExpand] = useState<string[]>([]);
  const [filters, setFilters] = useState<Filters>(DEFAULT_FILTERS);
  const [groupIp, setGroupIp] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [layouting, setLayouting] = useState(false);
  const [exporting, setExporting] = useState(false);
  const canvas = useRef<GraphCanvasHandle>(null);

  const graph = useGraph(investigation.id, {
    archive,
    withFindings,
    expand,
    groupIp,
    changes: showChanges,
  });
  const findings = useFindings(investigation.id, {}, true);
  const diff = useDiff(investigation.id, { lowConfidence: archive }, showChanges);
  const marked = useMemo(
    () =>
      graph.data
        ? showChanges
          ? withChanges(graph.data, diff.data)
          : { graph: graph.data, changes: new Map(), goneHidden: 0 }
        : undefined,
    [graph.data, diff.data, showChanges],
  );
  const data = marked?.graph;
  const noPrevious =
    showChanges && diff.error instanceof ApiError && diff.error.code === "no_previous_scan";
  const number = useCallback((value: number) => formatNumber(value, language), [language]);

  const visible = useMemo(
    () => (data ? visibleIds(data, filters) : new Set<string>()),
    [data, filters],
  );
  const degrees = useMemo(() => degree(data?.edges ?? []), [data]);
  const kinds = useMemo(
    () => NODE_KINDS.filter((kind) => data?.nodes.some((node) => node.kind === kind)),
    [data],
  );
  const chipKinds = useMemo(
    () => FILTER_KINDS.filter((kind) => data?.nodes.some((node) => filterKind(node) === kind)),
    [data],
  );
  const crowded = useMemo(() => (data ? crowdedAddresses(data) : []), [data]);
  const shownNodes = useMemo(
    () => keyboardOrder((data?.nodes ?? []).filter((node) => visible.has(node.id))),
    [data, visible],
  );
  const selected = data?.nodes.find((node) => node.id === selectedId) ?? null;

  const name = useCallback(
    (node: GraphNode) =>
      node.group
        ? node.label
          ? groupCaption(node, number)
          : t("graph.rest", { total: number(node.group.hidden) })
        : node.label,
    [number, t],
  );
  const text = useMemo<CanvasText>(
    () => ({
      label: (node: GraphNode) => {
        const badge = showChanges ? groupChangeBadge(node, t, number) : "";
        return badge ? `${name(node)}\n${badge}` : name(node);
      },
      edge: (type) => t(`graph.edge.${type}`, { defaultValue: type }),
      takeover: t("graph.badge.takeover"),
      description: t("graph.canvas", {
        nodes: number(data?.stats.nodes ?? 0),
        edges: number(data?.stats.edges ?? 0),
      }),
    }),
    [name, number, t, data, showChanges],
  );

  const toggleGroup = useCallback((node: GraphNode) => {
    const key = node.group?.key;
    if (key) setExpand((current) => (current.includes(key) ? current : [...current, key]));
    else if (node.member_of) {
      const owner = node.member_of;
      setExpand((current) => current.filter((value) => value !== owner));
    }
    setSelectedId(null);
  }, []);

  const select = useCallback((id: string | null) => {
    setSelectedId(id);
    if (id) canvas.current?.focus(id);
  }, []);

  const onKeyDown = (event: React.KeyboardEvent) => {
    const index = shownNodes.findIndex((node) => node.id === selectedId);
    const move = (step: number) => {
      const next = shownNodes[(index + step + shownNodes.length) % shownNodes.length];
      if (next) select(next.id);
    };
    const actions: Record<string, () => void> = {
      ArrowRight: () => move(1),
      ArrowDown: () => move(1),
      ArrowLeft: () => move(-1),
      ArrowUp: () => move(-1),
      Escape: () => select(null),
      Enter: () => selected && (selected.group || selected.member_of) && toggleGroup(selected),
      "+": () => canvas.current?.zoomIn(),
      "=": () => canvas.current?.zoomIn(),
      "-": () => canvas.current?.zoomOut(),
      "0": () => canvas.current?.fit(),
    };
    const action = actions[event.key];
    if (action) {
      event.preventDefault();
      action();
    }
  };

  const exportPng = async () => {
    if (!canvas.current) return;
    setExporting(true);
    try {
      const image = await canvas.current.png();
      const title = `${investigation.domain} · ${t("nav.graph")}`;
      const composed = await composePng(
        image,
        title,
        legendSpec(t, kinds, showChanges && Boolean(diff.data)),
      );
      download(composed, `${investigation.domain}-graph.png`);
    } finally {
      setExporting(false);
    }
  };

  const setShowChanges = (value: boolean) => {
    const updated = new URLSearchParams(params);
    if (value) updated.set("changes", "1");
    else updated.delete("changes");
    setParams(updated, { replace: true });
  };

  const setView = (next: "graph" | "list") => {
    const updated = new URLSearchParams(params);
    if (next === "list") updated.set("view", "list");
    else updated.delete("view");
    setParams(updated, { replace: true });
  };

  if (graph.isPending) {
    return (
      <div className="space-y-3" aria-busy="true" aria-label={t("graph.loading")}>
        <Skeleton className="h-9 w-80" />
        <Skeleton className="h-[min(70vh,640px)] min-h-[420px]" />
      </div>
    );
  }
  if (graph.isError || !data) return <ErrorState onRetry={() => void graph.refetch()} />;
  if (!data.nodes.length) {
    return (
      <EmptyState
        icon={Share2}
        title={t("graph.emptyTitle")}
        description={t("graph.emptyDescription")}
      />
    );
  }

  const panel = selected && (
    <NodePanel
      node={selected}
      investigationId={investigation.id}
      findings={nodeFindings(selected, findings.data?.items ?? [])}
      connections={degrees.get(selected.id) ?? 0}
      onClose={() => select(null)}
      onToggleGroup={toggleGroup}
    />
  );
  const announcement = selected ? t("graph.selected", { label: name(selected) }) : "";

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <GraphFilters
          filters={filters}
          onFilters={setFilters}
          kinds={chipKinds}
          withFindings={withFindings}
          onWithFindings={setWithFindings}
          archive={archive}
          onArchive={setArchive}
          groupIp={groupIp}
          onGroupIp={(value) => {
            setGroupIp(value);
            setExpand([]);
          }}
          showChanges={showChanges}
          onShowChanges={setShowChanges}
        />
        <div
          role="group"
          aria-label={t("graph.view.label")}
          className="flex rounded-md border p-0.5"
        >
          {(["graph", "list"] as const).map((value) => (
            <button
              key={value}
              type="button"
              aria-pressed={view === value}
              onClick={() => setView(value)}
              className={cn(
                "flex h-7 items-center gap-1.5 rounded px-2.5 text-sm focus-visible:outline-2 focus-visible:outline-ring",
                view === value
                  ? "bg-elevated text-foreground"
                  : "text-secondary hover:text-foreground",
              )}
            >
              {value === "graph" ? (
                <LayoutGrid className="size-3.5" aria-hidden />
              ) : (
                <List className="size-3.5" aria-hidden />
              )}
              {t(`graph.view.${value}`)}
            </button>
          ))}
        </div>
      </div>

      <GraphNotices
        graph={data}
        expand={expand}
        archive={archive}
        onShowArchive={() => setArchive(true)}
        onCollapse={(key) => setExpand((current) => current.filter((value) => value !== key))}
        filteredOut={data.nodes.length - visible.size}
        crowded={groupIp ? [] : crowded}
        onGroupIp={() => setGroupIp(true)}
      />

      {showChanges && (
        <p className="text-xs text-secondary" aria-live="polite">
          {noPrevious
            ? t("changes.emptyDescription")
            : diff.data &&
              t("graph.changesCompared", {
                date: formatShortDateTime(diff.data.base.created_at, language),
                id: shortId(diff.data.base.id),
              })}
          {marked && marked.goneHidden > 0 && (
            <> {t("graph.changesGoneHidden", { total: number(marked.goneHidden) })}</>
          )}
        </p>
      )}

      <p className="sr-only" aria-live="polite">
        {announcement}
      </p>

      {view === "list" ? (
        <div className="grid gap-4 xl:grid-cols-[1fr_20rem]">
          <GraphList
            nodes={shownNodes}
            degrees={degrees}
            selectedId={selectedId}
            onSelect={(id) => select(id)}
            name={name}
          />
          {panel && <div className="rounded-lg border bg-surface xl:max-h-[70vh]">{panel}</div>}
        </div>
      ) : (
        <div className="grid gap-4 lg:grid-cols-[1fr_20rem]">
          <div className="space-y-2">
            <div
              tabIndex={0}
              onKeyDown={onKeyDown}
              aria-describedby="graph-keyboard-help"
              className="relative h-[min(70vh,680px)] min-h-[420px] overflow-hidden rounded-lg border bg-background focus-visible:outline-2 focus-visible:outline-ring"
            >
              <Suspense fallback={<Skeleton className="absolute inset-0" />}>
                <GraphCanvas
                  ref={canvas}
                  graph={data}
                  visible={visible}
                  selectedId={selectedId}
                  text={text}
                  onSelect={select}
                  onToggleGroup={toggleGroup}
                  onLayout={setLayouting}
                  changes={marked?.changes}
                />
              </Suspense>
              <div
                role="toolbar"
                aria-label={t("graph.controls")}
                className="absolute top-2 right-2 flex gap-0.5 rounded-md border bg-surface/95 p-0.5"
              >
                <ToolButton label={t("graph.zoomIn")} onClick={() => canvas.current?.zoomIn()}>
                  <ZoomIn className="size-4" aria-hidden />
                </ToolButton>
                <ToolButton label={t("graph.zoomOut")} onClick={() => canvas.current?.zoomOut()}>
                  <ZoomOut className="size-4" aria-hidden />
                </ToolButton>
                <ToolButton label={t("graph.fit")} onClick={() => canvas.current?.fit()}>
                  <Maximize className="size-4" aria-hidden />
                </ToolButton>
                <ToolButton
                  label={t("graph.relayout")}
                  onClick={() => canvas.current?.relayout()}
                  disabled={layouting}
                >
                  <RefreshCw className="size-4" aria-hidden />
                </ToolButton>
                <ToolButton
                  label={t("graph.exportPng")}
                  onClick={() => void exportPng()}
                  disabled={exporting || layouting}
                >
                  <Download className="size-4" aria-hidden />
                </ToolButton>
              </div>
              {(layouting || graph.isFetching) && (
                <p
                  role="status"
                  className="absolute bottom-2 left-2 rounded-md border bg-surface/95 px-2.5 py-1 text-xs text-secondary"
                >
                  {layouting ? t("graph.layoutRunning") : t("graph.loading")}
                </p>
              )}
            </div>
            <p id="graph-keyboard-help" className="text-xs text-subtle">
              {t("graph.keyboard")}
            </p>
          </div>
          <div className="rounded-lg border bg-surface lg:max-h-[min(70vh,680px)]">
            {panel ?? (
              <div className="p-4">
                <Legend kinds={kinds} changes={showChanges && Boolean(diff.data)} />
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
