import { createColumnHelper } from "@tanstack/react-table";
import { FileText } from "lucide-react";
import { useMemo } from "react";
import { useTranslation } from "react-i18next";
import { Link, useNavigate } from "react-router-dom";

import { investigationPath, reportPath } from "@/app/nav";
import { SeverityBadge } from "@/components/shared/badges";
import { DataTable } from "@/components/shared/DataTable";
import { EmptyState, ErrorState, PageHeader, PageSkeleton } from "@/components/shared/layout";
import { useLanguage } from "@/i18n";
import { useInvestigationList } from "@/lib/api/hooks";
import type { InvestigationListItem } from "@/lib/api/types";
import { formatDateTime } from "@/lib/format";
import { SEVERITIES } from "@/lib/severity";

const column = createColumnHelper<InvestigationListItem>();
const LINK =
  "rounded text-sm hover:text-primary focus-visible:outline-2 focus-visible:outline-ring";

/** Report links for the latest finished scans. */
export default function ReportsPage() {
  const { t } = useTranslation();
  const language = useLanguage();
  const navigate = useNavigate();
  const { data, isPending, isError, refetch } = useInvestigationList(100, 0);
  const items = useMemo(() => (data?.items ?? []).filter((item) => item.status === "done"), [data]);

  const columns = useMemo(
    () => [
      column.accessor("domain", {
        header: t("table.domain"),
        cell: (info) => <span className="font-mono text-[13px] break-all">{info.getValue()}</span>,
      }),
      column.accessor("created_at", {
        header: t("table.created"),
        cell: (info) => (
          <span className="text-secondary">{formatDateTime(info.getValue(), language)}</span>
        ),
      }),
      column.display({
        id: "findings",
        header: t("table.findings"),
        cell: ({ row }) => {
          const counts = row.original.finding_counts;
          const present = SEVERITIES.filter((severity) => counts[severity]);
          return present.length ? (
            <span className="flex flex-wrap gap-1">
              {present.map((severity) => (
                <SeverityBadge key={severity} severity={severity} count={counts[severity]} />
              ))}
            </span>
          ) : (
            <span className="text-subtle">—</span>
          );
        },
      }),
      column.display({
        id: "actions",
        header: "",
        cell: ({ row }) => (
          <span className="flex justify-end gap-4" onClick={(event) => event.stopPropagation()}>
            <Link to={investigationPath(row.original.id)} className={`${LINK} text-secondary`}>
              {t("reportsPage.scan")}
            </Link>
            <Link to={reportPath(row.original.id)} className={`${LINK} text-primary`}>
              {t("reportsPage.open")}
            </Link>
          </span>
        ),
      }),
    ],
    [t, language],
  );

  if (isPending) return <PageSkeleton />;
  if (isError) return <ErrorState onRetry={() => void refetch()} />;

  return (
    <div className="space-y-6">
      <PageHeader title={t("nav.reports")} description={t("reportsPage.description")} />
      {items.length === 0 ? (
        <EmptyState
          icon={FileText}
          title={t("reportsPage.emptyTitle")}
          description={t("reportsPage.emptyDescription")}
        />
      ) : (
        <DataTable
          data={items}
          columns={columns}
          template="minmax(10rem,2fr) 11rem minmax(12rem,2fr) minmax(10rem,auto)"
          label={t("nav.reports")}
          onRowClick={(item) => navigate(reportPath(item.id))}
        />
      )}
    </div>
  );
}
