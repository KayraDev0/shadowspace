import { lazy, Suspense } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import { investigationPath } from "@/app/nav";
import { Button } from "@/components/ui/button";
import { Card, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import type { SubdomainFacts } from "@/lib/api/facts";

const SourceChart = lazy(() => import("@/components/shared/SourceChart"));
const BAR_SPACE = 28;

/** Overview section: how many subdomains there are and where they were found. */
export function SubdomainSummary({
  investigationId,
  facts,
}: {
  investigationId: string;
  facts: SubdomainFacts;
}) {
  const { t } = useTranslation();
  const { counts } = facts;
  if (!counts) return null;
  const page = investigationPath(investigationId, "subdomains");
  const stats = [
    { key: "total", query: "" },
    { key: "resolved", query: "?status=resolved" },
    { key: "unresolved", query: "?status=unresolved" },
    { key: "wildcard", query: "?status=wildcard" },
    // Only worth a tile when some lookups actually failed.
    ...(counts.unknown ? [{ key: "unknown", query: "?status=unknown" }] : []),
  ] as { key: "total" | "resolved" | "unresolved" | "wildcard" | "unknown"; query: string }[];
  const sources = Object.entries(facts.sources ?? {}).sort(([, a], [, b]) => b - a);

  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <Card className="space-y-3">
        <div className="flex items-center justify-between">
          <CardTitle>{t("overview.subdomains")}</CardTitle>
          <Button asChild variant="ghost" size="sm">
            <Link to={page}>{t("overview.allSubdomains")}</Link>
          </Button>
        </div>
        <ul className="grid grid-cols-2 gap-2 sm:grid-cols-4">
          {stats.map(({ key, query }) => (
            <li key={key}>
              <Link
                to={`${page}${query}`}
                className="block rounded-md border px-3 py-2 hover:border-border-hover focus-visible:outline-2 focus-visible:outline-ring"
              >
                <span className="block text-sm text-secondary">
                  {key === "total" ? t("overview.total") : t(`subdomainStatus.${key}`)}
                </span>
                <span className="text-2xl font-semibold tabular-nums">{counts[key] ?? 0}</span>
              </Link>
            </li>
          ))}
        </ul>
        {/* Set apart from the statuses, which already include these names. */}
        {counts.archive_only !== undefined && (
          <Link
            to={`${page}?confidence=low`}
            className="flex items-center justify-between gap-4 rounded-md border border-dashed px-3 py-2 hover:border-border-hover focus-visible:outline-2 focus-visible:outline-ring"
          >
            <span className="min-w-0">
              <span className="block text-sm text-secondary">{t("overview.archiveOnly")}</span>
              <span className="block text-xs text-subtle">{t("overview.archiveOnlyNote")}</span>
            </span>
            <span className="text-2xl font-semibold text-secondary tabular-nums">
              {counts.archive_only}
            </span>
          </Link>
        )}
      </Card>
      <Card>
        <CardTitle className="mb-2">{t("overview.sources")}</CardTitle>
        {sources.length ? (
          <>
            {/* The fixed height reserves the space while the chart loads. */}
            <div style={{ height: Math.max(sources.length, 3) * BAR_SPACE }}>
              <Suspense fallback={<Skeleton className="h-full" />}>
                <SourceChart sources={sources} />
              </Suspense>
            </div>
            <p className="mt-2 text-xs text-subtle">{t("overview.sourcesNote")}</p>
          </>
        ) : (
          <p className="text-sm text-secondary">{t("subdomains.emptyDescription")}</p>
        )}
      </Card>
    </div>
  );
}
