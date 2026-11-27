/**
 * Draws the relation graph off screen on white, exports it with the legend (composePng) and
 * shows the image, so the printed page holds a plain picture instead of a live canvas.
 */
import { lazy, Suspense, useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";

import { Skeleton } from "@/components/ui/skeleton";
import type { CanvasText, GraphCanvasHandle } from "@/features/graph/GraphCanvas";
import { composeCanvas } from "@/features/graph/exportPng";
import { legendSpec } from "@/features/graph/Legend";
import {
  DEFAULT_FILTERS,
  LIGHT_GRAPH_COLORS,
  NODE_KINDS,
  groupCaption,
  visibleIds,
} from "@/features/graph/model";
import type { Language } from "@/i18n";
import { useGraph } from "@/lib/api/hooks";
import type { GraphNode } from "@/lib/api/types";
import { formatNumber } from "@/lib/format";

const GraphCanvas = lazy(() => import("@/features/graph/GraphCanvas"));

type State = { kind: "drawing" } | { kind: "done"; url: string } | { kind: "failed" };

export function ReportGraph({
  id,
  domain,
  lang,
  onSettled,
}: {
  id: string;
  domain: string;
  lang: Language;
  /** Called once the image is ready or has failed: printing may start. */
  onSettled: () => void;
}) {
  const { t } = useTranslation();
  const graph = useGraph(id, {});
  const canvas = useRef<GraphCanvasHandle>(null);
  const [state, setState] = useState<State>({ kind: "drawing" });
  const started = useRef(false);
  const settled = useRef(onSettled);
  settled.current = onSettled;

  const data = graph.data;
  const visible = useMemo(
    () => (data ? visibleIds(data, DEFAULT_FILTERS) : new Set<string>()),
    [data],
  );
  const kinds = useMemo(
    () => NODE_KINDS.filter((kind) => data?.nodes.some((node) => node.kind === kind)),
    [data],
  );
  const text = useMemo<CanvasText>(() => {
    const number = (value: number) => formatNumber(value, lang);
    return {
      label: (node: GraphNode) =>
        node.group
          ? node.label
            ? groupCaption(node, number)
            : t("graph.rest", { total: number(node.group.hidden) })
          : node.label,
      edge: (type) => t(`graph.edge.${type}`, { defaultValue: type }),
      takeover: t("graph.badge.takeover"),
      description: t("report.section.graph"),
    };
  }, [t, lang]);

  const failed = graph.isError || (data !== undefined && data.nodes.length === 0);
  useEffect(() => {
    if (failed) settled.current();
  }, [failed]);
  useEffect(
    () => () => {
      if (state.kind === "done") URL.revokeObjectURL(state.url);
    },
    [state],
  );

  const onLayout = async (running: boolean) => {
    if (running || started.current || !canvas.current) return;
    started.current = true;
    try {
      const image = await canvas.current.png();
      const composed = await composeCanvas(
        image,
        `${domain} · ${t("report.section.graph")}`,
        legendSpec(t, kinds, false, LIGHT_GRAPH_COLORS),
        LIGHT_GRAPH_COLORS,
      );
      // A data URL, not `toBlob`: it is synchronous, so headless printing (make report-check)
      // does not stall on it, and the image survives being printed from another window.
      setState({ kind: "done", url: composed.toDataURL("image/png") });
    } catch {
      setState({ kind: "failed" });
    } finally {
      settled.current();
    }
  };

  if (failed || state.kind === "failed") {
    return (
      <p className="text-sm text-secondary">
        {data && data.nodes.length === 0 ? t("report.graph.empty") : t("report.graph.failed")}
      </p>
    );
  }

  return (
    <figure className="space-y-2 break-inside-avoid">
      {state.kind === "done" ? (
        <img
          src={state.url}
          alt={t("report.graph.caption")}
          className="mx-auto max-h-[230mm] w-full rounded-lg border object-contain"
        />
      ) : (
        <Skeleton className="aspect-[4/3] w-full" aria-label={t("report.preparing")} />
      )}
      <figcaption className="text-xs text-secondary">{t("report.graph.caption")}</figcaption>
      {data && state.kind === "drawing" && (
        // Off screen but laid out: Cytoscape needs a real size to draw into.
        <div
          aria-hidden
          className="pointer-events-none fixed top-0 -left-[4000px] h-[900px] w-[1200px]"
        >
          <Suspense fallback={null}>
            <GraphCanvas
              ref={canvas}
              graph={data}
              visible={visible}
              selectedId={null}
              text={text}
              onSelect={() => undefined}
              onToggleGroup={() => undefined}
              onLayout={(running) => void onLayout(running)}
              colors={LIGHT_GRAPH_COLORS}
            />
          </Suspense>
        </div>
      )}
    </figure>
  );
}
