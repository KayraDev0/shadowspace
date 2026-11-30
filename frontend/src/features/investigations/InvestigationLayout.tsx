import { FileText, TriangleAlert } from "lucide-react";
import { Suspense } from "react";
import { useTranslation } from "react-i18next";
import { Link, NavLink, Outlet, useNavigate, useParams } from "react-router-dom";

import { INVESTIGATION_NAV, investigationPath, reportPath } from "@/app/nav";
import { DemoBadge } from "@/components/shared/badges";
import { ErrorState, PageHeader, PageSkeleton } from "@/components/shared/layout";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { DeleteButton } from "@/features/investigations/DeleteButton";
import { RescanButton } from "@/features/investigations/RescanButton";
import { CollectorList, ScanProgress } from "@/features/investigations/ScanProgress";
import {
  ScanOutcomeNotices,
  StopButton,
  Tier2Banner,
} from "@/features/investigations/Tier2Notices";
import { useLanguage } from "@/i18n";
import { ApiError } from "@/lib/api/client";
import { createErrorMessage } from "@/lib/api/errors";
import {
  isActive,
  useCreateInvestigation,
  useInvestigation,
  useInvestigationEvents,
} from "@/lib/api/hooks";
import { formatDateTime } from "@/lib/format";
import { cn } from "@/lib/utils";

export default function InvestigationLayout() {
  const { t } = useTranslation();
  const language = useLanguage();
  const navigate = useNavigate();
  const { id } = useParams();
  const { data, error, isPending, refetch } = useInvestigation(id);
  const create = useCreateInvestigation();
  const connected = useInvestigationEvents(id, isActive(data?.status));

  if (isPending) return <PageSkeleton />;
  if (!data) {
    const missing = error instanceof ApiError && (error.status === 404 || error.status === 422);
    return (
      <ErrorState
        title={missing ? t("errors.notFound") : undefined}
        onRetry={missing ? undefined : () => void refetch()}
      />
    );
  }

  const rescan = () =>
    create.mutate(
      { domain: data.domain },
      {
        onSuccess: (next) => navigate(investigationPath(next.id)),
      },
    );
  const hasErrors = data.collectors.some(
    (collector) => collector.errors.length > 0 || (collector.warnings?.length ?? 0) > 0,
  );

  return (
    <div className="space-y-6">
      <PageHeader
        title={data.domain}
        badge={data.is_demo && <DemoBadge />}
        description={`${t("scan.startedAt")}: ${formatDateTime(data.created_at, language)}`}
        actions={
          isActive(data.status) ? (
            <StopButton id={data.id} />
          ) : (
            <div className="flex flex-wrap items-center gap-2">
              {data.status === "done" && (
                <Button variant="outline" asChild>
                  <Link to={reportPath(data.id)}>
                    <FileText aria-hidden />
                    {t("history.report")}
                  </Link>
                </Button>
              )}
              <DeleteButton investigation={data} onDeleted={() => navigate("/investigations")} />
              <RescanButton
                changed={data.changed_limits}
                disabled={create.isPending}
                onRescan={rescan}
              />
            </div>
          )
        }
      />
      {create.isError && (
        <p role="alert" className="text-sm text-severity-critical">
          {createErrorMessage(create.error)}
        </p>
      )}

      {isActive(data.status) && data.tier2 && (
        <Tier2Banner domain={data.domain} audit={data.tier2} />
      )}

      {isActive(data.status) ? (
        <ScanProgress investigation={data} connected={connected} />
      ) : data.status === "failed" ? (
        <Card className="mx-auto max-w-2xl space-y-2">
          <h2 className="flex items-center gap-2 font-medium">
            <TriangleAlert className="size-4 text-rose-400" aria-hidden />
            {t("scan.failedTitle")}
          </h2>
          <p className="text-sm text-secondary">{t("scan.failedDescription")}</p>
          <CollectorList collectors={data.collectors} />
        </Card>
      ) : (
        <>
          <nav aria-label={t("nav.sections")} className="flex flex-wrap gap-x-0.5 border-b">
            {INVESTIGATION_NAV.filter((item) => !item.soon).map((item) => (
              <NavLink
                key={item.key}
                to={investigationPath(data.id, item.path)}
                end={item.path === ""}
                className={({ isActive: active }) =>
                  cn(
                    "border-b-2 px-2.5 py-2 text-sm whitespace-nowrap focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring",
                    active
                      ? "!border-b-primary text-foreground"
                      : "!border-b-transparent text-secondary hover:text-foreground",
                  )
                }
              >
                {t(`nav.${item.key}`)}
              </NavLink>
            ))}
          </nav>
          <ScanOutcomeNotices investigation={data} />
          {hasErrors && (
            <details className="rounded-lg border bg-surface px-4 py-3 text-sm">
              <summary className="cursor-pointer text-severity-medium">
                {t("scan.warnings")}
              </summary>
              <CollectorList collectors={data.collectors} />
            </details>
          )}
          <Suspense fallback={<PageSkeleton />}>
            <Outlet context={data} />
          </Suspense>
        </>
      )}
    </div>
  );
}
