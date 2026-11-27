import type { Grade, Severity, SeverityCounts } from "@/lib/api/types";

/** Most severe first. The colours are the same everywhere (see the ui-design skill). */
export const SEVERITIES: readonly Severity[] = ["critical", "high", "medium", "low", "info"];

export const SEVERITY_BADGE: Record<Severity, string> = {
  critical: "bg-severity-critical/12 text-severity-critical-text",
  high: "bg-severity-high/12 text-severity-high",
  medium: "bg-severity-medium/12 text-severity-medium",
  low: "bg-severity-low/12 text-severity-low-text",
  // The info hue itself is too dim for text on dark surfaces (WCAG AA).
  info: "bg-severity-info/20 text-secondary",
};

export const SEVERITY_COLOR: Record<Severity, string> = {
  critical: "var(--color-severity-critical)",
  high: "var(--color-severity-high)",
  medium: "var(--color-severity-medium)",
  low: "var(--color-severity-low)",
  info: "var(--color-severity-info)",
};

export const GRADE_STYLE: Record<Grade, string> = {
  A: "bg-emerald-500/12 text-emerald-400",
  B: "bg-lime-500/12 text-lime-400",
  C: "bg-yellow-500/12 text-yellow-400",
  D: "bg-orange-500/12 text-orange-400",
  F: "bg-rose-500/12 text-rose-400",
};

export function totalFindings(counts: SeverityCounts): number {
  return SEVERITIES.reduce((sum, severity) => sum + (counts[severity] ?? 0), 0);
}
