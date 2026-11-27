import { CircleSlash, LockOpen, Share2, ShieldCheck, type LucideIcon } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import { investigationPath } from "@/app/nav";
import { FindingCard } from "@/components/shared/FindingCard";
import { Badge, GradeBadge } from "@/components/shared/badges";
import { LazySeverityChart } from "@/components/shared/LazySeverityChart";
import { EmptyState, ErrorState } from "@/components/shared/layout";
import { Button } from "@/components/ui/button";
import { Card, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { SubdomainSummary } from "@/features/subdomains/SubdomainSummary";
import { useCurrentInvestigation } from "@/features/investigations/context";
import { ExposureSummaries } from "@/features/investigations/ExposureSummaries";
import { ScanCoverage } from "@/features/investigations/ScanCoverage";
import { TakeoverAlert } from "@/features/takeover/TakeoverAlert";
import { useFindings } from "@/lib/api/hooks";
import { formatNumber } from "@/lib/format";
import { useLanguage } from "@/i18n";
import { internetDbFailure, tlsSettled } from "@/lib/phase3";
import type { CategoryGrade } from "@/lib/api/types";
import type { Category } from "@/lib/categories";

const TOP = 5;

/** Reasons shown as a label where the letter would be: nothing to grade, nothing wrong. */
const LABELS: Partial<Record<CategoryGrade["reason"], { icon: LucideIcon; text: LabelKey }>> = {
  tls_not_used: { icon: LockOpen, text: "grade.tlsNotUsed" },
  no_cname: { icon: CircleSlash, text: "grade.noCname" },
};
type LabelKey = "grade.tlsNotUsed" | "grade.noCname";

function GradeCard({
  grade,
  why,
  settled,
}: {
  grade: CategoryGrade;
  why?: string;
  /** For unused TLS with hosts that could not be seen: how many it was verified on. */
  settled?: { verified: number; total: number };
}) {
  const { t } = useTranslation();
  const language = useLanguage();
  const number = (value: number) => formatNumber(value, language);
  const category = grade.category as Category;
  const label = LABELS[grade.reason];
  return (
    <Card className="flex gap-4">
      {label ? (
        <span className="inline-grid size-12 shrink-0 place-items-center rounded-lg bg-elevated text-secondary">
          <label.icon className="size-5" aria-hidden />
        </span>
      ) : (
        <GradeBadge grade={grade.grade} className="size-12 text-2xl" />
      )}
      <div className="min-w-0 space-y-1">
        <h3 className="font-medium">{t(`category.${category}`)}</h3>
        {label && <Badge>{t(label.text)}</Badge>}
        <p className="text-sm text-secondary">
          {t(`grade.${grade.reason}`, {
            severity: grade.worst_severity ? t(`severity.${grade.worst_severity}`) : "",
            rules: grade.rule_ids.join(", "),
          })}
        </p>
        {why && <p className="text-xs text-secondary">{why}</p>}
        {grade.incomplete && grade.grade && (
          <p className="text-xs text-severity-medium">{t("grade.incomplete")}</p>
        )}
        {settled && (
          <>
            <p className="text-xs text-severity-medium">{t("grade.incompleteUngraded")}</p>
            <p className="text-xs text-secondary">
              {t("grade.verifiedOn", {
                verified: number(settled.verified),
                total: number(settled.total),
              })}
            </p>
          </>
        )}
        {grade.https_unseen > 0 && (
          <p className="text-xs text-secondary">
            {t("grade.httpsUnseen", { total: number(grade.https_unseen) })}
          </p>
        )}
        {grade.coverage.map((item) => (
          // Neutral: a limit that was set, not something that failed.
          <p key={item.limit} className="text-xs text-secondary">
            {t(`coverageLimit.${item.limit}`, {
              selected: number(item.selected),
              total: item.at_least
                ? t("coverageLimit.atLeast", { total: number(item.total) })
                : number(item.total),
            })}
          </p>
        ))}
      </div>
    </Card>
  );
}

export default function OverviewTab() {
  const { t } = useTranslation();
  const { investigation, subdomain, takeover, targets, wildcard, internetdb, tls } =
    useCurrentInvestigation();
  const failure = internetDbFailure(internetdb);
  const findings = useFindings(investigation.id, { limit: TOP }, true);
  const assets = Object.entries(investigation.asset_counts);

  return (
    <div className="space-y-6">
      <TakeoverAlert investigationId={investigation.id} facts={takeover} />
      <section className="space-y-3">
        <h2 className="font-medium">{t("overview.grades")}</h2>
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-4">
          {investigation.grades.map((grade) => (
            <GradeCard
              key={grade.category}
              grade={grade}
              settled={
                grade.reason === "tls_not_used" && grade.incomplete
                  ? tlsSettled(tls.hosts ?? [])
                  : undefined
              }
              why={
                grade.category === "exposure" && !grade.grade && failure
                  ? t(`internetDbError.${failure.reason}`)
                  : undefined
              }
            />
          ))}
        </div>
      </section>

      <ExposureSummaries />

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardTitle className="mb-2">{t("overview.distribution")}</CardTitle>
          <LazySeverityChart counts={investigation.finding_counts} />
        </Card>
        <Card>
          <CardTitle className="mb-3">{t("overview.assets")}</CardTitle>
          <dl className="grid grid-cols-2 gap-4 sm:grid-cols-3">
            {assets.map(([type, count]) => (
              <div key={type}>
                <dt className="text-sm text-secondary">{t(`assetTypes.${type}` as never)}</dt>
                <dd className="text-2xl font-semibold tabular-nums">{count}</dd>
              </div>
            ))}
          </dl>
        </Card>
      </div>

      <Card className="flex flex-wrap items-center gap-4">
        <span className="inline-grid size-10 shrink-0 place-items-center rounded-lg bg-elevated text-secondary">
          <Share2 className="size-5" aria-hidden />
        </span>
        <div className="min-w-0 flex-1">
          <h2 className="font-medium">{t("graph.overview.title")}</h2>
          <p className="text-sm text-secondary">{t("graph.overview.description")}</p>
        </div>
        <Button asChild variant="outline" size="sm">
          <Link to={investigationPath(investigation.id, "graph")}>{t("graph.overview.open")}</Link>
        </Button>
      </Card>

      <SubdomainSummary investigationId={investigation.id} facts={subdomain} />

      <ScanCoverage
        apex={investigation.registrable_domain}
        targets={targets}
        wildcard={wildcard}
        collectors={investigation.collectors}
      />

      <section className="space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="font-medium">{t("overview.topFindings")}</h2>
          <Button asChild variant="ghost" size="sm">
            <Link to={investigationPath(investigation.id, "findings")}>
              {t("overview.allFindings")}
            </Link>
          </Button>
        </div>
        {findings.isPending ? (
          <Skeleton className="h-40" />
        ) : findings.isError ? (
          <ErrorState onRetry={() => void findings.refetch()} />
        ) : findings.data.total === 0 ? (
          <EmptyState
            icon={ShieldCheck}
            title={t("overview.noFindings")}
            description={t("overview.noFindingsDescription")}
          />
        ) : (
          findings.data.items.map((finding) => <FindingCard key={finding.id} finding={finding} />)
        )}
      </section>
    </div>
  );
}
