import { Check, CircleDashed, LoaderCircle, Minus, X, type LucideIcon } from "lucide-react";
import { useTranslation } from "react-i18next";

import { Card } from "@/components/ui/card";
import type { CollectorState, InvestigationDetail } from "@/lib/api/types";
import { translateMessage } from "@/lib/messages";
import { cn } from "@/lib/utils";

/** The collector whose `stats` describe subdomain discovery and verification. */
const VERIFIER = "subdomain_dns";

const ICONS: Record<CollectorState["status"], [LucideIcon, string]> = {
  pending: [CircleDashed, "text-subtle"],
  running: [LoaderCircle, "animate-spin text-primary motion-reduce:animate-none"],
  done: [Check, "text-emerald-400"],
  error: [X, "text-rose-400"],
  skipped: [Minus, "text-subtle"],
};

function Messages({ items, className }: { items: string[] | undefined; className: string }) {
  const { t, i18n } = useTranslation();
  if (!items?.length) return null;
  return (
    <ul className="mt-1.5 ml-7 space-y-0.5 text-xs break-words text-secondary">
      {items.map((raw, index) => (
        <li key={`${index}:${raw}`} className="flex gap-2">
          <span aria-hidden className={className}>
            •
          </span>
          <span className="min-w-0">
            {translateMessage(raw, {
              t: (key, params) => String(t(key as never, params as never)),
              exists: (key) => i18n.exists(key),
            })}
          </span>
        </li>
      ))}
    </ul>
  );
}

export function CollectorList({ collectors }: { collectors: CollectorState[] }) {
  const { t, i18n } = useTranslation();
  return (
    <ul className="divide-y divide-border">
      {collectors.map((collector) => {
        const [Icon, color] = ICONS[collector.status];
        const key = `collectors.${collector.name}`;
        return (
          <li key={collector.name} className="py-3">
            <div className="flex items-center gap-3 text-sm">
              <Icon className={cn("size-4 shrink-0", color)} aria-hidden />
              <span className="flex-1">{i18n.exists(key) ? t(key as never) : collector.name}</span>
              {/* Only the sources report just a `found` counter. */}
              {collector.name !== VERIFIER && collector.stats?.found !== undefined && (
                <span className="text-xs tabular-nums text-secondary">
                  {t("scan.sourceFound", { total: collector.stats.found })}
                </span>
              )}
              {collector.duration_ms !== null && (
                <span className="font-mono text-xs text-subtle">{collector.duration_ms} ms</span>
              )}
              <span className="w-20 text-right text-secondary">
                {t(`collectorStatus.${collector.status}`)}
              </span>
            </div>
            <Messages items={collector.errors} className="text-severity-critical" />
            <Messages items={collector.warnings} className="text-severity-medium" />
          </li>
        );
      })}
    </ul>
  );
}

function ProgressBar({ label, percent }: { label: string; percent: number }) {
  return (
    <div
      role="progressbar"
      aria-label={label}
      aria-valuenow={percent}
      aria-valuemin={0}
      aria-valuemax={100}
      className="h-1.5 overflow-hidden rounded-full bg-elevated"
    >
      <div
        className="h-full bg-primary transition-[width] duration-200 motion-reduce:transition-none"
        style={{ width: `${percent}%` }}
      />
    </div>
  );
}

/** Names found so far and, once DNS verification starts, how far it has got. */
function SubdomainCounters({ collectors }: { collectors: CollectorState[] }) {
  const { t } = useTranslation();
  const stats = collectors.find((collector) => collector.name === VERIFIER)?.stats ?? {};
  const { found = 0, total = 0, checked = 0, resolved = 0 } = stats;
  return (
    <div className="space-y-2 rounded-md border bg-background px-3 py-2.5 text-sm">
      <div className="flex justify-between gap-4">
        <span className="text-secondary">{t("scan.subdomainsFound")}</span>
        <span className="font-mono tabular-nums">{found}</span>
      </div>
      {/* Reserved from the start, so nothing jumps when verification begins. */}
      <div className="flex justify-between gap-4 text-xs text-subtle">
        <span>
          {total > 0 ? t("scan.verifying", { checked, total }) : t("scan.verificationWaiting")}
        </span>
        <span>{t("scan.resolved", { resolved })}</span>
      </div>
      <ProgressBar
        label={t("scan.verificationLabel")}
        percent={total > 0 ? Math.round((checked / total) * 100) : 0}
      />
    </div>
  );
}

export function ScanProgress({
  investigation,
  connected = true,
}: {
  investigation: InvestigationDetail;
  connected?: boolean;
}) {
  const { t } = useTranslation();
  return (
    <Card className="mx-auto max-w-2xl space-y-4">
      <div className="flex items-baseline justify-between gap-4">
        <h2 className="font-medium">{t("scan.progress")}</h2>
        <span className="font-mono text-sm text-secondary">{investigation.progress}%</span>
      </div>
      <ProgressBar label={t("scan.progress")} percent={investigation.progress} />
      <p role="status" className="text-sm text-severity-medium empty:hidden">
        {connected ? "" : t("scan.reconnecting")}
      </p>
      <SubdomainCounters collectors={investigation.collectors} />
      <div aria-live="polite">
        <CollectorList collectors={investigation.collectors} />
      </div>
    </Card>
  );
}
