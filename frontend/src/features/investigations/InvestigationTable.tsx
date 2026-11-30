import { createColumnHelper } from "@tanstack/react-table";
import { useMemo } from "react";
import { useTranslation } from "react-i18next";
import { Link, useNavigate } from "react-router-dom";

import { investigationPath } from "@/app/nav";
import { DemoBadge, SeverityBadge, StatusBadge } from "@/components/shared/badges";
import { DataTable } from "@/components/shared/DataTable";
import { DeleteButton } from "@/features/investigations/DeleteButton";
import { useLanguage } from "@/i18n";
import type { InvestigationListItem } from "@/lib/api/types";
import { formatDateTime } from "@/lib/format";
import { SEVERITIES, totalFindings } from "@/lib/severity";

const column = createColumnHelper<InvestigationListItem>();

export function InvestigationTable({
  items,
  deletable = false,
}: {
  items: InvestigationListItem[];
  /** Adds a delete button to every row (the investigations page). */
  deletable?: boolean;
}) {
  const { t } = useTranslation();
  const language = useLanguage();
  const navigate = useNavigate();

  const columns = useMemo(
    () => [
      column.accessor("domain", {
        header: t("table.domain"),
        cell: (info) => (
          <span className="flex flex-wrap items-center gap-2">
            <Link
              to={investigationPath(info.row.original.id)}
              onClick={(event) => event.stopPropagation()}
              className="rounded font-mono text-[13px] break-all hover:text-primary focus-visible:outline-2 focus-visible:outline-ring"
            >
              {info.getValue()}
            </Link>
            {info.row.original.is_demo && <DemoBadge />}
          </span>
        ),
      }),
      column.accessor("status", {
        header: t("table.status"),
        cell: (info) => <StatusBadge status={info.getValue()} />,
      }),
      column.accessor((row) => totalFindings(row.finding_counts), {
        id: "findings",
        header: t("table.findings"),
        cell: ({ row }) => {
          const counts = row.original.finding_counts;
          const present = SEVERITIES.filter((severity) => counts[severity]);
          return present.length ? (
            <div className="flex flex-wrap gap-1">
              {present.map((severity) => (
                <SeverityBadge key={severity} severity={severity} count={counts[severity]} />
              ))}
            </div>
          ) : (
            <span className="text-subtle">—</span>
          );
        },
      }),
      column.accessor("created_at", {
        header: t("table.created"),
        cell: (info) => (
          <span className="text-secondary">{formatDateTime(info.getValue(), language)}</span>
        ),
      }),
      ...(deletable
        ? [
            column.display({
              id: "actions",
              header: () => <span className="sr-only">{t("deleteScan.button")}</span>,
              cell: ({ row }) => (
                <div className="flex justify-end">
                  <DeleteButton investigation={row.original} compact />
                </div>
              ),
            }),
          ]
        : []),
    ],
    [t, language, deletable],
  );

  return (
    <DataTable
      data={items}
      columns={columns}
      template={`minmax(10rem,2fr) 8rem minmax(12rem,3fr) 11rem${deletable ? " 3rem" : ""}`}
      label={t("nav.investigations")}
      onRowClick={(item) => navigate(investigationPath(item.id))}
    />
  );
}
