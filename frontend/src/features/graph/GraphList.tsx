import { createColumnHelper } from "@tanstack/react-table";
import { useMemo } from "react";
import { useTranslation } from "react-i18next";

import { SeverityBadge, SourceBadge } from "@/components/shared/badges";
import { DataTable } from "@/components/shared/DataTable";
import { useLanguage } from "@/i18n";
import type { GraphNode } from "@/lib/api/types";
import { formatNumber } from "@/lib/format";
import { SEVERITIES } from "@/lib/severity";

export interface ListRow {
  node: GraphNode;
  name: string;
  kind: string;
  severityRank: number;
  findings: number;
  connections: number;
}

const column = createColumnHelper<ListRow>();

/** The same nodes as the graph, as a searchable and sortable table (accessible alternative). */
export function GraphList({
  nodes,
  degrees,
  selectedId,
  onSelect,
  name,
}: {
  nodes: GraphNode[];
  degrees: ReadonlyMap<string, number>;
  selectedId: string | null;
  onSelect: (id: string) => void;
  /** Display name of a node (group captions are composed by the page). */
  name: (node: GraphNode) => string;
}) {
  const { t } = useTranslation();
  const language = useLanguage();
  const rows = useMemo(
    () =>
      nodes.map((node): ListRow => ({
        node,
        name: name(node),
        kind: t(`graph.kind.${node.kind}`),
        severityRank: node.severity ? SEVERITIES.length - SEVERITIES.indexOf(node.severity) : 0,
        findings: node.finding_count ?? 0,
        connections: degrees.get(node.id) ?? 0,
      })),
    [nodes, degrees, name, t],
  );
  const columns = useMemo(
    () => [
      column.accessor("name", {
        header: t("graph.list.name"),
        cell: (info) => <span className="font-mono text-[13px] break-all">{info.getValue()}</span>,
      }),
      column.accessor("kind", { header: t("graph.list.kind") }),
      column.accessor("severityRank", {
        header: t("graph.list.severity"),
        cell: (info) => {
          const severity = info.row.original.node.severity;
          return severity ? <SeverityBadge severity={severity} /> : null;
        },
        enableGlobalFilter: false,
      }),
      column.accessor("findings", {
        header: t("graph.list.findings"),
        cell: (info) => (
          <span className="tabular-nums">{formatNumber(info.getValue(), language)}</span>
        ),
        enableGlobalFilter: false,
      }),
      column.accessor("connections", {
        header: t("graph.list.connections"),
        cell: (info) => (
          <span className="tabular-nums">{formatNumber(info.getValue(), language)}</span>
        ),
        enableGlobalFilter: false,
      }),
      column.display({
        id: "badges",
        header: t("graph.list.badges"),
        cell: (info) => (
          <span className="flex flex-wrap gap-1">
            {(info.row.original.node.badges ?? []).map((badge) => (
              <SourceBadge
                key={badge}
                source={badge}
                label={t(`graph.badge.${badge}`, { defaultValue: badge })}
              />
            ))}
          </span>
        ),
      }),
    ],
    [t, language],
  );
  return (
    <DataTable
      data={rows}
      columns={columns}
      template="minmax(14rem,2fr) minmax(7rem,1fr) 7rem 5rem 5rem minmax(8rem,1fr)"
      label={t("graph.list.label")}
      onRowClick={(row) => onSelect(row.node.id)}
      rowClassName={(row) => (row.node.id === selectedId ? "bg-elevated" : undefined)}
      minWidth="52rem"
    />
  );
}
