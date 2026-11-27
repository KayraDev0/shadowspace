/** Change markers shared by the Changes tab, the graph legend and the report. */
import {
  ArrowRight,
  ArrowUpDown,
  Check,
  CircleSlash,
  Info,
  Minus,
  PenLine,
  Plus,
  Repeat,
  type LucideIcon,
} from "lucide-react";
import { useTranslation } from "react-i18next";

import { useLanguage } from "@/i18n";
import type { AttributeChange, Change, FindingNote, NotComparable } from "@/lib/api/types";
import { formatDate } from "@/lib/format";
import { cn } from "@/lib/utils";

const BASE = "inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 text-xs font-medium";

const CHANGE_STYLE: Record<Change, { icon: LucideIcon; className: string }> = {
  new: { icon: Plus, className: "bg-emerald-500/12 text-emerald-400" },
  gone: { icon: Minus, className: "bg-elevated text-secondary" },
  changed: { icon: PenLine, className: "bg-yellow-500/12 text-yellow-400" },
  resolved: { icon: Check, className: "bg-emerald-500/12 text-emerald-400" },
  persisting: { icon: Repeat, className: "bg-elevated text-secondary" },
  severity_changed: { icon: ArrowUpDown, className: "bg-yellow-500/12 text-yellow-400" },
};

/** Icon and text, so the colour never carries the meaning alone. */
export function ChangeMarker({
  change,
  comparable = true,
}: {
  change: Change;
  comparable?: boolean;
}) {
  const { t } = useTranslation();
  if (!comparable) {
    return (
      <span className={cn(BASE, "border border-dashed bg-transparent text-secondary")}>
        <CircleSlash className="size-3" aria-hidden />
        {t("changes.change.notComparable")}
      </span>
    );
  }
  const { icon: Icon, className } = CHANGE_STYLE[change];
  return (
    <span className={cn(BASE, className)}>
      <Icon className="size-3" aria-hidden />
      <span className={change === "gone" ? "line-through" : undefined}>
        {t(`changes.change.${change}`)}
      </span>
    </span>
  );
}

/** Neutral on purpose: a note qualifies a difference, it is not a problem itself. */
export function NoteBadge({ note }: { note: FindingNote }) {
  const { t } = useTranslation();
  const hint = t(`changes.noteHint.${note}`);
  return (
    <span className={cn(BASE, "bg-elevated text-secondary")} title={hint}>
      <Info className="size-3" aria-hidden />
      {t(`changes.note.${note}`)}
      <span className="sr-only">: {hint}</span>
    </span>
  );
}

export function ReasonText({ reason }: { reason: NotComparable | null | undefined }) {
  const { t } = useTranslation();
  if (!reason) return null;
  return <span className="text-xs text-secondary">{t(`changes.reason.${reason}`)}</span>;
}

export function formatChangeValue(field: string, value: unknown, language: string): string {
  if (value === null || value === undefined || value === "") return "—";
  if (Array.isArray(value)) return value.length ? value.map(String).join(", ") : "—";
  if (field === "certificate_expires" && typeof value === "string") {
    return formatDate(value, language);
  }
  if (typeof value === "boolean") return value ? "✓" : "✗";
  return typeof value === "object" ? JSON.stringify(value) : String(value);
}

/** Lists show what left and what came; single values as "before → after". */
export function AttributeChangeRow({ change }: { change: AttributeChange }) {
  const { t } = useTranslation();
  const language = useLanguage();
  const label = t(`changes.field.${change.field}`, { defaultValue: change.field });
  const { before, after } = change;

  if (Array.isArray(before) && Array.isArray(after)) {
    const was = new Set(before.map(String));
    const now = new Set(after.map(String));
    const removed = [...was].filter((item) => !now.has(item));
    const added = [...now].filter((item) => !was.has(item));
    return (
      <div className="grid gap-1 sm:grid-cols-[10rem_1fr]">
        <dt className="text-secondary">{label}</dt>
        <dd className="flex flex-wrap gap-1">
          {removed.map((item) => (
            <span
              key={`-${item}`}
              className="rounded bg-elevated px-1.5 font-mono text-xs text-secondary line-through"
            >
              <span className="sr-only">{t("changes.removed")}: </span>
              {item}
            </span>
          ))}
          {added.map((item) => (
            <span
              key={`+${item}`}
              className="rounded bg-emerald-500/12 px-1.5 font-mono text-xs text-emerald-400"
            >
              <span className="sr-only">{t("changes.added")}: </span>+{item}
            </span>
          ))}
          {!removed.length && !added.length && (
            <span className="font-mono text-xs text-secondary">
              {formatChangeValue(change.field, after, language)}
            </span>
          )}
        </dd>
      </div>
    );
  }

  return (
    <div className="grid gap-1 sm:grid-cols-[10rem_1fr]">
      <dt className="text-secondary">{label}</dt>
      <dd className="flex flex-wrap items-center gap-1.5 font-mono text-xs break-all">
        <span className="text-secondary line-through">
          {formatChangeValue(change.field, before, language)}
        </span>
        <ArrowRight className="size-3 shrink-0 text-subtle" aria-label="→" />
        <span className="text-foreground">{formatChangeValue(change.field, after, language)}</span>
      </dd>
    </div>
  );
}
