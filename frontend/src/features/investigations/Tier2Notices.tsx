import { CircleStop, Info, Radar, TriangleAlert } from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import { verificationsPath } from "@/app/nav";
import { ConfirmDialog } from "@/components/shared/ConfirmDialog";
import { Button } from "@/components/ui/button";
import { useLanguage } from "@/i18n";
import { useStopInvestigation } from "@/lib/api/hooks";
import type { InvestigationDetail, Tier2Audit } from "@/lib/api/types";
import { formatDuration, formatNumber } from "@/lib/format";

/**
 * Calm but unmistakable: active queries are going out to the target's name servers. When the
 * start-of-scan re-check failed (known live from the progress stream) it says Tier 1 goes on.
 */
export function Tier2Banner({ domain, audit }: { domain: string; audit: Tier2Audit }) {
  const { t, i18n } = useTranslation();
  if (audit.outcome === "denied") {
    const reason = recheckText(audit, t, (key) => i18n.exists(key));
    return (
      <div
        role="status"
        className="flex items-start gap-3 rounded-lg border !border-severity-medium/40 bg-severity-medium/8 px-4 py-3 text-sm"
      >
        <TriangleAlert className="mt-0.5 size-4 shrink-0 text-severity-medium" aria-hidden />
        <div className="min-w-0 space-y-1">
          <p className="font-medium">{t("tier2Scan.deniedLive")}</p>
          <p className="text-secondary">{t("tier2Scan.deniedLiveDetail")}</p>
          {reason && <p className="text-foreground">{reason}</p>}
          <Link
            to={verificationsPath(audit.verified_domain ?? domain)}
            className="inline-block rounded text-primary underline-offset-2 hover:underline focus-visible:outline-2 focus-visible:outline-ring"
          >
            {t("tier2Scan.deniedVerify")}
          </Link>
        </div>
      </div>
    );
  }
  return (
    <div
      role="status"
      className="flex items-start gap-3 rounded-lg border !border-primary/40 bg-primary/8 px-4 py-3 text-sm"
    >
      <Radar className="mt-0.5 size-4 shrink-0 text-primary" aria-hidden />
      <div className="min-w-0">
        <p className="font-medium">{t("tier2Scan.banner")}</p>
        <p className="text-secondary">{t("tier2Scan.bannerDetail", { domain })}</p>
      </div>
    </div>
  );
}

/** Stops a running scan after a confirmation; what was collected is kept. */
export function StopButton({ id }: { id: string }) {
  const { t } = useTranslation();
  const [asking, setAsking] = useState(false);
  const stop = useStopInvestigation(id);
  return (
    <div className="flex flex-wrap items-center gap-2">
      {stop.isError && (
        <p role="alert" className="text-sm text-severity-critical">
          {t("tier2Scan.stopFailed")}
        </p>
      )}
      <Button
        variant="outline"
        size="sm"
        onClick={() => setAsking(true)}
        disabled={stop.isPending || stop.isSuccess}
        aria-haspopup="dialog"
      >
        <CircleStop aria-hidden />
        {t(stop.isPending || stop.isSuccess ? "tier2Scan.stopping" : "tier2Scan.stop")}
      </Button>
      <ConfirmDialog
        open={asking}
        onOpenChange={setAsking}
        icon={<CircleStop className="mt-0.5 size-5 shrink-0 text-severity-medium" aria-hidden />}
        title={t("tier2Scan.stopTitle")}
        description={t("tier2Scan.stopDescription")}
        cancelLabel={t("tier2Scan.stopCancel")}
        confirmLabel={t("tier2Scan.stopConfirm")}
        onConfirm={() => {
          setAsking(false);
          stop.mutate();
        }}
      />
    </div>
  );
}

function Notice({
  icon: Icon,
  tone,
  title,
  children,
}: {
  icon: typeof Info;
  tone: "warning" | "neutral";
  title: string;
  children: React.ReactNode;
}) {
  return (
    <section
      role="note"
      className="flex gap-3 rounded-lg border bg-surface px-4 py-3 text-sm"
      aria-label={title}
    >
      <Icon
        className={
          tone === "warning"
            ? "mt-0.5 size-4 shrink-0 text-severity-medium"
            : "mt-0.5 size-4 shrink-0 text-secondary"
        }
        aria-hidden
      />
      <div className="min-w-0 space-y-1">
        <h2 className="font-medium">{title}</h2>
        <div className="space-y-1 text-secondary">{children}</div>
      </div>
    </section>
  );
}

function recheckText(
  audit: Tier2Audit,
  t: ReturnType<typeof useTranslation>["t"],
  exists: (key: string) => boolean,
) {
  const code = audit.recheck_error;
  if (!code) return null;
  for (const key of [`messages.tier2_recheck_${code}`, `messages.${code}`]) {
    if (exists(key)) return t(key as never);
  }
  return code;
}

/** Notes for a finished scan: stopped by the user, Tier 2 refused at the start, Tier 2 totals. */
export function ScanOutcomeNotices({ investigation }: { investigation: InvestigationDetail }) {
  const { t, i18n } = useTranslation();
  const language = useLanguage();
  const audit = investigation.tier2;
  const notices: React.ReactNode[] = [];

  if (investigation.status === "stopped") {
    notices.push(
      <Notice key="stopped" icon={CircleStop} tone="warning" title={t("tier2Scan.stoppedTitle")}>
        <p>{t("tier2Scan.stoppedDescription")}</p>
      </Notice>,
    );
  }
  if (audit?.outcome === "denied") {
    const reason = recheckText(audit, t, (key) => i18n.exists(key));
    notices.push(
      <Notice key="denied" icon={TriangleAlert} tone="warning" title={t("tier2Scan.deniedTitle")}>
        <p>{t("tier2Scan.deniedDescription")}</p>
        {reason && <p className="text-foreground">{reason}</p>}
        <Link
          to={verificationsPath(audit.verified_domain ?? investigation.domain)}
          className="inline-block rounded text-primary underline-offset-2 hover:underline focus-visible:outline-2 focus-visible:outline-ring"
        >
          {t("tier2Scan.deniedVerify")}
        </Link>
      </Notice>,
    );
  } else if (audit && (audit.outcome === "completed" || audit.outcome === "stopped")) {
    const total = Number(audit.queries.total ?? 0);
    const limit = audit.queries.limit_reached;
    notices.push(
      <Notice key="tier2" icon={Radar} tone="neutral" title={t("tier2Scan.summaryTitle")}>
        <p>
          {t("tier2Scan.summary", {
            total: formatNumber(total, language),
            duration: formatDuration((audit.duration_ms ?? 0) / 1000, t),
          })}
          {" · "}
          {t(`tier2Scan.outcome.${audit.outcome}`)}
          {audit.queries.verified === false && (
            <>
              {" · "}
              <span className="text-severity-medium">{t("tier2Scan.unverified")}</span>
            </>
          )}
          {typeof limit === "string" && (
            <>
              {" · "}
              {t("report.methodology.tier2.limitReached", {
                limit: t(`tier2Scan.limitReached.${limit}` as never, { defaultValue: limit }),
              })}
            </>
          )}
        </p>
      </Notice>,
    );
  }
  if (!notices.length) return null;
  return <div className="space-y-3">{notices}</div>;
}
