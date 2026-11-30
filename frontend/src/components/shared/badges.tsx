import { FlaskConical, Radar } from "lucide-react";
import { useTranslation } from "react-i18next";

import type { Grade, InvestigationStatus, Severity } from "@/lib/api/types";
import { GRADE_STYLE, SEVERITY_BADGE } from "@/lib/severity";
import { ACTIVE_SOURCES, sourceName } from "@/lib/sources";
import type { NameConfidence, SubdomainStatus } from "@/lib/subdomains";
import { cn } from "@/lib/utils";

const BASE = "inline-flex items-center gap-1.5 rounded-md px-2 py-0.5 text-xs font-medium";

export function Badge({ className, children }: { className?: string; children: React.ReactNode }) {
  return <span className={cn(BASE, "bg-elevated text-secondary", className)}>{children}</span>;
}

export function SeverityBadge({ severity, count }: { severity: Severity; count?: number }) {
  const { t } = useTranslation();
  return (
    <span className={cn(BASE, SEVERITY_BADGE[severity])}>
      {t(`severity.${severity}`)}
      {count !== undefined && <span className="tabular-nums">{count}</span>}
    </span>
  );
}

export function GradeBadge({ grade, className }: { grade: Grade | null; className?: string }) {
  const { t } = useTranslation();
  return (
    <span
      className={cn(
        "inline-grid size-10 shrink-0 place-items-center rounded-lg font-mono text-xl font-semibold",
        grade ? GRADE_STYLE[grade] : "bg-elevated text-subtle",
        className,
      )}
      aria-label={grade ?? t("grade.notEvaluated")}
    >
      {grade ?? "–"}
    </span>
  );
}

const STATUS_DOT: Record<InvestigationStatus, string> = {
  pending: "bg-subtle",
  running: "bg-primary animate-pulse motion-reduce:animate-none",
  done: "bg-emerald-400",
  failed: "bg-rose-400",
  stopped: "bg-severity-medium",
};

export function StatusBadge({ status }: { status: InvestigationStatus }) {
  const { t } = useTranslation();
  return (
    <Badge>
      <span className={cn("size-1.5 rounded-full", STATUS_DOT[status])} aria-hidden />
      {t(`status.${status}`)}
    </Badge>
  );
}

const SUBDOMAIN_STATUS_STYLE: Record<SubdomainStatus, string> = {
  resolved: "bg-emerald-500/12 text-emerald-400",
  unresolved: "bg-elevated text-secondary",
  wildcard: "bg-violet-500/12 text-violet-300",
  unknown: "border border-dashed bg-transparent text-secondary",
};

export function SubdomainStatusBadge({ status }: { status: SubdomainStatus }) {
  const { t } = useTranslation();
  return (
    <span className={cn(BASE, SUBDOMAIN_STATUS_STYLE[status])}>
      {t(`subdomainStatus.${status}`)}
    </span>
  );
}

/** Not a severity, so it stays neutral: the text carries the meaning. */
const NAME_CONFIDENCE_STYLE: Record<NameConfidence, string> = {
  high: "bg-elevated text-foreground",
  medium: "bg-elevated text-secondary",
  low: "border border-dashed bg-transparent text-secondary",
};

export function NameConfidenceBadge({ confidence }: { confidence: NameConfidence }) {
  const { t } = useTranslation();
  return (
    <span
      className={cn(BASE, NAME_CONFIDENCE_STYLE[confidence])}
      title={t(`nameConfidenceHint.${confidence}`)}
    >
      {t(`nameConfidence.${confidence}`)}
    </span>
  );
}

/** A discovery source; Tier 2 methods are outlined with an icon so they stand out. */
export function SourceBadge({ source, label }: { source: string; label?: string }) {
  const { t } = useTranslation();
  const text = label ?? sourceName(source, t);
  if (!ACTIVE_SOURCES.has(source)) return <Badge>{text}</Badge>;
  return (
    <span className={cn(BASE, "border border-border-hover bg-transparent text-foreground")}>
      <Radar className="size-3 text-secondary" aria-hidden />
      {text}
      <span className="sr-only"> (Tier 2)</span>
    </span>
  );
}

/** Sample data from `make tier2-demo SAVE=1`: never mistaken for a real scan. */
export function DemoBadge() {
  const { t } = useTranslation();
  return (
    <span
      className={cn(BASE, "border border-dashed !border-severity-medium/60 text-severity-medium")}
      title={t("demo.hint")}
    >
      <FlaskConical className="size-3" aria-hidden />
      {t("demo.badge")}
      <span className="sr-only">: {t("demo.hint")}</span>
    </span>
  );
}
