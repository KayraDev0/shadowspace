import { createColumnHelper } from "@tanstack/react-table";
import { lazy, Suspense, useMemo } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import { investigationPath, reportPath } from "@/app/nav";
import { SeverityBadge, StatusBadge } from "@/components/shared/badges";
import { DataTable } from "@/components/shared/DataTable";
import { Card, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { useLanguage } from "@/i18n";
import { useDomainHistory } from "@/lib/api/hooks";
import type { HistoryItem } from "@/lib/api/types";
import { formatNumber, formatShortDateTime, shortId } from "@/lib/format";
import { SEVERITIES } from "@/lib/severity";

const GradeHistoryChart = lazy(() => import("./GradeHistoryChart"));
const column = createColumnHelper<HistoryItem>();
const LINK =
  "rounded text-sm text-secondary hover:text-primary focus-visible:outline-2 focus-visible:outline-ring";

/** Every scan of this domain, with the grade trend and links to compare or report. */
export function DomainHistory({
  domain,
  currentId,
  currentCreated,
}: {
  domain: string;
  currentId: string;
  currentCreated: string;
}) {
  const { t } = useTranslation();
  const language = useLanguage();
  const history = useDomainHistory(domain);
  const items = useMemo(() => history.data?.items ?? [], [history.data]);
  const finished = items.filter((item) => item.status === "done").length;

  const columns = useMemo(
    () => [
      column.accessor("created_at", {
        header: t("history.date"),
        cell: ({ row, getValue }) => (
          <span className="flex flex-wrap items-baseline gap-x-2">
            <Link
              to={investigationPath(row.original.id)}
              className="rounded tabular-nums hover:text-primary focus-visible:outline-2 focus-visible:outline-ring"
            >
              {formatShortDateTime(getValue(), language)}
            </Link>
            <span className="font-mono text-xs text-secondary">{shortId(row.original.id)}</span>
            {row.original.id === currentId && (
              <span className="text-xs text-primary">{t("history.current")}</span>
            )}
          </span>
        ),
      }),
      column.accessor("status", {
        header: t("history.status"),
        cell: (info) => <StatusBadge status={info.getValue()} />,
      }),
      column.display({
        id: "findings",
        header: t("history.findings"),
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
        id: "grades",
        header: t("overview.grades"),
        cell: ({ row }) => (
          <span className="inline-flex gap-1.5 font-mono text-xs text-secondary">
            {row.original.grades.map((grade) => (
              <abbr
                key={grade.category}
                title={t(`category.${grade.category}` as never)}
                className="no-underline"
              >
                {grade.grade ?? "–"}
              </abbr>
            ))}
          </span>
        ),
      }),
      column.display({
        id: "actions",
        header: "",
        cell: ({ row }) => {
          const item = row.original;
          // Only finished scans older than this one make a sensible comparison base.
          const comparable =
            item.status === "done" && item.id !== currentId && item.created_at < currentCreated;
          return (
            <span className="flex justify-end gap-3">
              {comparable && (
                <Link
                  to={`${investigationPath(currentId, "changes")}?base=${item.id}`}
                  className={LINK}
                >
                  {t("history.compare")}
                </Link>
              )}
              {item.status === "done" && (
                <Link to={reportPath(item.id)} className={LINK}>
                  {t("history.report")}
                </Link>
              )}
            </span>
          );
        },
      }),
    ],
    [t, language, currentId, currentCreated],
  );

  return (
    <Card className="space-y-4">
      <CardTitle>{t("history.title")}</CardTitle>
      {history.isPending ? (
        <Skeleton className="h-40" />
      ) : (
        <>
          <section aria-label={t("history.chart")} className="space-y-2">
            <p className="text-xs text-secondary">{t("history.chart")}</p>
            {finished >= 2 ? (
              // Reserved height per row of small charts: no layout shift while Recharts loads.
              <Suspense fallback={<Skeleton className="h-28" />}>
                <GradeHistoryChart items={items} />
              </Suspense>
            ) : (
              <p className="text-sm text-secondary">{t("history.chartEmpty")}</p>
            )}
          </section>
          <DataTable
            data={items}
            columns={columns}
            template="minmax(12rem,1.4fr) 8rem minmax(10rem,1.6fr) 7rem minmax(8rem,auto)"
            label={t("history.title")}
            minWidth="44rem"
          />
          {history.data && history.data.total > items.length && (
            <p className="text-xs text-secondary">
              {t("history.more", {
                count: formatNumber(items.length, language),
                total: formatNumber(history.data.total, language),
              })}
            </p>
          )}
        </>
      )}
    </Card>
  );
}
