import { Plus, Radar } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import { LazySeverityChart } from "@/components/shared/LazySeverityChart";
import {
  EmptyState,
  ErrorState,
  PageHeader,
  PageSkeleton,
  StatCard,
} from "@/components/shared/layout";
import { Button } from "@/components/ui/button";
import { Card, CardTitle } from "@/components/ui/card";
import { InvestigationTable } from "@/features/investigations/InvestigationTable";
import { useInvestigationList } from "@/lib/api/hooks";
import { totalFindings } from "@/lib/severity";

const RECENT = 10;

export default function DashboardPage() {
  const { t } = useTranslation();
  const { data, isPending, isError, refetch } = useInvestigationList(RECENT);

  if (isPending) return <PageSkeleton />;
  if (isError) return <ErrorState onRetry={() => void refetch()} />;

  const newButton = (
    <Button asChild>
      <Link to="/new">
        <Plus aria-hidden />
        {t("nav.newInvestigation")}
      </Link>
    </Button>
  );
  const totals = data.severity_totals;

  return (
    <div className="space-y-6">
      <PageHeader
        title={t("nav.dashboard")}
        description={t("dashboard.subtitle")}
        actions={newButton}
      />
      {data.total === 0 ? (
        <EmptyState
          icon={Radar}
          title={t("dashboard.emptyTitle")}
          description={t("dashboard.emptyDescription")}
          action={newButton}
        />
      ) : (
        <>
          <div className="grid gap-4 lg:grid-cols-[1fr_1fr_1fr_2fr]">
            <StatCard label={t("dashboard.totalScans")} value={data.total} />
            <StatCard label={t("dashboard.totalFindings")} value={totalFindings(totals)} />
            <StatCard
              label={t("dashboard.severe")}
              value={(totals.critical ?? 0) + (totals.high ?? 0)}
            />
            <Card>
              <CardTitle className="mb-2">{t("dashboard.distribution")}</CardTitle>
              <LazySeverityChart counts={totals} />
            </Card>
          </div>
          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="font-medium">{t("dashboard.recent")}</h2>
              <Button asChild variant="ghost" size="sm">
                <Link to="/investigations">{t("dashboard.viewAll")}</Link>
              </Button>
            </div>
            <InvestigationTable items={data.items} />
          </div>
        </>
      )}
    </div>
  );
}
