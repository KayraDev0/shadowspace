import { ArrowRight, ChevronRight, GitCompareArrows } from "lucide-react";
import { useMemo, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { Link, useSearchParams } from "react-router-dom";

import { investigationPath } from "@/app/nav";
import { GradeBadge, SeverityBadge } from "@/components/shared/badges";
import { EmptyState, ErrorState } from "@/components/shared/layout";
import { VirtualList } from "@/components/shared/VirtualList";
import { Card, CardTitle } from "@/components/ui/card";
import { Select } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { useCurrentInvestigation } from "@/features/investigations/context";
import { useLanguage } from "@/i18n";
import { ApiError } from "@/lib/api/client";
import { useDiff, useDomainHistory } from "@/lib/api/hooks";
import type {
  AssetDiff,
  DiffMode,
  DiffOut,
  FindingDiff,
  GradeDiff,
  InvestigationSummary,
} from "@/lib/api/types";
import { formatNumber, formatShortDateTime, shortId } from "@/lib/format";
import { SEVERITIES } from "@/lib/severity";
import { cn } from "@/lib/utils";

import { AttributeChangeRow, ChangeMarker, NoteBadge, ReasonText } from "./markers";
import { ScopeNotices } from "./ScopeNotices";

const MODES: readonly DiffMode[] = ["current_rules", "stored"];
const sum = (counts: Record<string, number>) =>
  Object.values(counts).reduce((total, value) => total + value, 0);

function ScanStamp({ scan, label }: { scan: InvestigationSummary; label: string }) {
  const language = useLanguage();
  return (
    <Link
      to={investigationPath(scan.id)}
      className="group rounded-md focus-visible:outline-2 focus-visible:outline-ring"
    >
      <span className="sr-only">{label}: </span>
      <span className="text-base font-medium tabular-nums group-hover:text-primary">
        {formatShortDateTime(scan.created_at, language)}
      </span>{" "}
      <span className="font-mono text-xs text-secondary">{shortId(scan.id)}</span>
    </Link>
  );
}

function Toolbar({
  diff,
  head,
  base,
  mode,
  lowConfidence,
  onChange,
}: {
  diff: DiffOut | undefined;
  head: InvestigationSummary;
  base: string;
  mode: DiffMode;
  lowConfidence: boolean;
  onChange: (key: "base" | "mode" | "archive", value: string) => void;
}) {
  const { t } = useTranslation();
  const language = useLanguage();
  const history = useDomainHistory(head.domain);
  const options = (history.data?.items ?? []).filter(
    (item) => item.status === "done" && item.id !== head.id,
  );
  const label = (item: { id: string; created_at: string }) =>
    t("changes.scanLabel", {
      date: formatShortDateTime(item.created_at, language),
      id: shortId(item.id),
    });

  return (
    <Card className="space-y-4">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1" aria-live="polite">
        {diff ? (
          <ScanStamp scan={diff.base} label={t("changes.baseLabel")} />
        ) : (
          <span className="text-base text-secondary">—</span>
        )}
        <ArrowRight className="size-4 text-subtle" aria-label="→" />
        <ScanStamp scan={head} label={t("history.current")} />
      </div>
      <div className="flex flex-wrap items-end gap-x-6 gap-y-3">
        <label className="grid gap-1 text-xs text-secondary">
          {t("changes.baseLabel")}
          <Select
            value={base}
            onChange={(event) => onChange("base", event.target.value)}
            className="min-w-64"
          >
            <option value="">
              {t("changes.previous")}
              {!base && diff ? ` (${label(diff.base)})` : ""}
            </option>
            {options.map((item) => (
              <option key={item.id} value={item.id}>
                {label(item)}
              </option>
            ))}
          </Select>
        </label>
        <div className="grid gap-1">
          <span id="diff-mode" className="text-xs text-secondary">
            {t("changes.modeLabel")}
          </span>
          <div role="group" aria-labelledby="diff-mode" className="flex rounded-md border p-0.5">
            {MODES.map((value) => (
              <button
                key={value}
                type="button"
                aria-pressed={mode === value}
                title={t(`changes.modeHint.${value}`)}
                onClick={() => onChange("mode", value)}
                className={cn(
                  "h-7 rounded px-2.5 text-sm focus-visible:outline-2 focus-visible:outline-ring",
                  mode === value
                    ? "bg-elevated text-foreground"
                    : "text-secondary hover:text-foreground",
                )}
              >
                {t(`changes.mode.${value}`)}
              </button>
            ))}
          </div>
        </div>
        <label className="flex h-9 cursor-pointer items-center gap-2 text-sm text-secondary hover:text-foreground">
          <input
            type="checkbox"
            checked={lowConfidence}
            onChange={(event) => onChange("archive", event.target.checked ? "1" : "")}
            className="size-4 accent-[var(--color-primary)]"
          />
          {t("changes.lowConfidence")}
        </label>
      </div>
      <p className="text-xs text-secondary">{t(`changes.modeHint.${mode}`)}</p>
    </Card>
  );
}

function CountCard({ label, value, detail }: { label: string; value: number; detail?: ReactNode }) {
  const language = useLanguage();
  return (
    <div className="rounded-lg border bg-surface p-4">
      <p className="text-xs text-secondary">{label}</p>
      <p className={cn("mt-1.5 text-2xl font-semibold tabular-nums", !value && "text-secondary")}>
        {formatNumber(value, language)}
      </p>
      {detail && <div className="mt-1.5 flex flex-wrap gap-1">{detail}</div>}
    </div>
  );
}

function Summary({ diff }: { diff: DiffOut }) {
  const { t } = useTranslation();
  const language = useLanguage();
  const { counts } = diff.summary;
  const newBySeverity = SEVERITIES.filter((severity) => counts.findings_new[severity]);
  const notComparable = counts.assets_not_comparable + counts.findings_not_comparable;
  return (
    <section aria-labelledby="diff-summary" className="space-y-3">
      <h2 id="diff-summary" className="sr-only">
        {t("changes.summary")}
      </h2>
      <p className="text-base">{language === "en" ? diff.summary.text_en : diff.summary.text_tr}</p>
      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        <CountCard label={t("changes.count.assetsNew")} value={sum(counts.assets_new)} />
        <CountCard label={t("changes.count.assetsGone")} value={sum(counts.assets_gone)} />
        <CountCard label={t("changes.count.assetsChanged")} value={sum(counts.assets_changed)} />
        <CountCard
          label={t("changes.count.findingsNew")}
          value={sum(counts.findings_new)}
          detail={newBySeverity.map((severity) => (
            <SeverityBadge
              key={severity}
              severity={severity}
              count={counts.findings_new[severity]}
            />
          ))}
        />
        <CountCard label={t("changes.count.findingsResolved")} value={counts.findings_resolved} />
        <CountCard label={t("changes.count.gradesChanged")} value={counts.grades_changed} />
      </div>
      {notComparable > 0 && (
        <p className="text-xs text-secondary">
          {t("changes.count.notComparable", { total: formatNumber(notComparable, language) })}
        </p>
      )}
    </section>
  );
}

function Group({
  title,
  count,
  children,
  collapsed,
}: {
  title: string;
  count: number;
  children: ReactNode;
  collapsed?: boolean;
}) {
  const language = useLanguage();
  const heading = (
    <span className="flex items-center gap-2 text-sm font-medium">
      {title}
      <span className="rounded bg-elevated px-1.5 text-xs text-secondary tabular-nums">
        {formatNumber(count, language)}
      </span>
    </span>
  );
  if (collapsed) {
    return (
      <details className="group rounded-lg border bg-surface">
        <summary className="flex cursor-pointer list-none items-center gap-2 px-4 py-3 focus-visible:outline-2 focus-visible:outline-ring [&::-webkit-details-marker]:hidden">
          <ChevronRight
            className="size-4 text-secondary transition-transform group-open:rotate-90 motion-reduce:transition-none"
            aria-hidden
          />
          {heading}
        </summary>
        <div className="border-t">{children}</div>
      </details>
    );
  }
  return (
    <section className="rounded-lg border bg-surface">
      <h3 className="border-b px-4 py-3">{heading}</h3>
      {children}
    </section>
  );
}

const HOSTS_SHOWN = 5;

function Hosts({ assets, gone }: { assets: { value: string }[]; gone?: boolean }) {
  const { t } = useTranslation();
  if (!assets.length) return null;
  const rest = assets.length - HOSTS_SHOWN;
  return (
    <p className="flex flex-wrap gap-x-2 gap-y-0.5 font-mono text-xs text-secondary">
      {assets.slice(0, HOSTS_SHOWN).map((asset) => (
        <span key={asset.value} className={cn("break-all", gone && "line-through")}>
          {asset.value}
        </span>
      ))}
      {rest > 0 && <span className="font-sans">{t("common.showMore", { total: rest })}</span>}
    </p>
  );
}

function FindingRow({ item }: { item: FindingDiff }) {
  const { t } = useTranslation();
  const language = useLanguage();
  const gone = item.assets_gone ?? [];
  return (
    <div
      className={cn(
        "flex flex-wrap items-start gap-3 px-4 py-3",
        !item.comparable && "bg-background/40",
      )}
    >
      <div className="flex w-36 shrink-0 flex-wrap gap-1">
        <ChangeMarker change={item.change} comparable={item.comparable} />
      </div>
      <div className="flex shrink-0 items-center gap-1">
        {item.change === "severity_changed" && item.before_severity && (
          <>
            <SeverityBadge severity={item.before_severity} />
            <ArrowRight className="size-3 text-subtle" aria-label="→" />
          </>
        )}
        <SeverityBadge severity={item.severity} />
      </div>
      <div className="min-w-0 flex-1 space-y-1">
        <p className={cn("text-sm", item.change === "resolved" && "text-secondary")}>
          {language === "en" ? item.title_en : item.title_tr}
        </p>
        <p className="text-xs text-secondary">
          <span className="font-mono">{item.rule_id}</span> ·{" "}
          {t(`category.${item.category}` as never, { defaultValue: item.category })}
        </p>
        <Hosts assets={item.assets} gone={item.change === "resolved"} />
        {gone.length > 0 && (
          <p className="text-xs text-secondary">
            {t("changes.assetsGone", { hosts: gone.map((asset) => asset.value).join(", ") })}
          </p>
        )}
        {!item.comparable && <ReasonText reason={item.reason} />}
      </div>
      {item.note && <NoteBadge note={item.note} />}
    </div>
  );
}

function AssetRow({ item }: { item: AssetDiff }) {
  const { t } = useTranslation();
  return (
    <div className="space-y-2 px-4 py-3">
      <div className="flex flex-wrap items-center gap-3">
        <div className="w-36 shrink-0">
          <ChangeMarker change={item.change} comparable={item.comparable} />
        </div>
        <span
          className={cn(
            "font-mono text-[13px] break-all",
            item.change === "gone" && "text-secondary line-through",
          )}
        >
          {item.value}
        </span>
        <span className="text-xs text-secondary">
          {t(`assetTypes.${item.type}` as never, { defaultValue: item.type })}
        </span>
        {!item.comparable && <ReasonText reason={item.reason} />}
        {(item.reason === "method_changed" || item.reason === "method_unknown") && (
          <NoteBadge note={item.reason} />
        )}
      </div>
      {item.changes && item.changes.length > 0 && (
        <dl className="space-y-1 text-xs sm:pl-39">
          {item.changes.map((change) => (
            <AttributeChangeRow key={change.field} change={change} />
          ))}
        </dl>
      )}
    </div>
  );
}

function GradeChanges({ grades }: { grades: GradeDiff[] }) {
  const { t } = useTranslation();
  const changed = grades.filter((grade) => !grade.comparable || grade.before !== grade.after);
  return (
    <Card className="space-y-3">
      <CardTitle>{t("changes.group.grades")}</CardTitle>
      {changed.length === 0 ? (
        <p className="text-sm text-secondary">{t("changes.gradesUnchanged")}</p>
      ) : (
        <ul className="flex flex-wrap gap-x-8 gap-y-3">
          {changed.map((grade) => (
            <li key={grade.category} className="flex items-center gap-2">
              <span className="w-32 text-sm">{t(`category.${grade.category}` as never)}</span>
              <GradeBadge grade={grade.before} className="size-8 text-base" />
              <ArrowRight className="size-3.5 text-subtle" aria-label="→" />
              <GradeBadge grade={grade.after} className="size-8 text-base" />
              {!grade.comparable && <ReasonText reason={grade.reason} />}
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

const FINDING_GROUPS = ["new", "severity_changed", "resolved"] as const;
const ASSET_GROUPS = [
  ["new", "assetsNew"],
  ["gone", "assetsGone"],
  ["changed", "assetsChanged"],
] as const;

export function DiffBody({ diff }: { diff: DiffOut }) {
  const { t } = useTranslation();
  const language = useLanguage();
  const findings = useMemo(() => {
    const comparable = diff.findings.filter((item) => item.comparable);
    return {
      ...Object.fromEntries(
        FINDING_GROUPS.map((change) => [
          change,
          comparable.filter((item) => item.change === change),
        ]),
      ),
      persisting: comparable.filter((item) => item.change === "persisting"),
      notComparable: diff.findings.filter((item) => !item.comparable),
    } as Record<(typeof FINDING_GROUPS)[number] | "persisting" | "notComparable", FindingDiff[]>;
  }, [diff]);
  const assets = useMemo(
    () => ({
      new: diff.assets.filter((item) => item.comparable && item.change === "new"),
      gone: diff.assets.filter((item) => item.comparable && item.change === "gone"),
      changed: diff.assets.filter((item) => item.comparable && item.change === "changed"),
      notComparable: diff.assets.filter((item) => !item.comparable),
    }),
    [diff],
  );
  const findingKey = (item: FindingDiff) => `${item.rule_id}:${item.change}:${item.comparable}`;
  const assetKey = (item: AssetDiff) => `${item.type}:${item.value}`;
  const renderFinding = (item: FindingDiff) => <FindingRow item={item} />;
  const renderAsset = (item: AssetDiff) => <AssetRow item={item} />;

  const nothing =
    diff.assets.length === 0 &&
    diff.findings.every((item) => item.comparable && item.change === "persisting") &&
    diff.summary.counts.grades_changed === 0;

  return (
    <div className="space-y-6">
      <ScopeNotices diff={diff} />
      <Summary diff={diff} />
      {nothing ? (
        <EmptyState
          icon={GitCompareArrows}
          title={t("changes.noChanges")}
          description={t("changes.noChangesDescription")}
        />
      ) : (
        <GradeChanges grades={diff.grades} />
      )}

      <section aria-labelledby="diff-findings" className="space-y-3">
        <h2 id="diff-findings" className="text-sm font-medium text-secondary">
          {t("changes.group.findings")}
        </h2>
        {FINDING_GROUPS.map(
          (change) =>
            findings[change].length > 0 && (
              <Group
                key={change}
                title={t(`changes.group.${change}`)}
                count={findings[change].length}
              >
                <VirtualList
                  items={findings[change]}
                  itemKey={findingKey}
                  renderItem={renderFinding}
                  label={t(`changes.group.${change}`)}
                />
              </Group>
            ),
        )}
        {findings.notComparable.length > 0 && (
          <Group title={t("changes.group.notComparable")} count={findings.notComparable.length}>
            <VirtualList
              items={findings.notComparable}
              itemKey={findingKey}
              renderItem={renderFinding}
              label={t("changes.group.notComparable")}
            />
          </Group>
        )}
        {findings.persisting.length > 0 && (
          <Group title={t("changes.group.persisting")} count={findings.persisting.length} collapsed>
            <VirtualList
              items={findings.persisting}
              itemKey={findingKey}
              renderItem={renderFinding}
              label={t("changes.group.persisting")}
            />
          </Group>
        )}
      </section>

      {diff.assets.length > 0 && (
        <section aria-labelledby="diff-assets" className="space-y-3">
          <h2 id="diff-assets" className="text-sm font-medium text-secondary">
            {t("changes.group.assets")}
          </h2>
          {diff.assets_truncated && (
            <p className="text-xs text-secondary">
              {t("changes.truncated", {
                shown: formatNumber(diff.assets.length, language),
                total: formatNumber(diff.assets_total, language),
              })}
            </p>
          )}
          {ASSET_GROUPS.map(
            ([change, key]) =>
              assets[change].length > 0 && (
                <Group key={change} title={t(`changes.group.${key}`)} count={assets[change].length}>
                  <VirtualList
                    items={assets[change]}
                    itemKey={assetKey}
                    renderItem={renderAsset}
                    label={t(`changes.group.${key}`)}
                  />
                </Group>
              ),
          )}
          {assets.notComparable.length > 0 && (
            <Group title={t("changes.group.notComparable")} count={assets.notComparable.length}>
              <VirtualList
                items={assets.notComparable}
                itemKey={assetKey}
                renderItem={renderAsset}
                label={t("changes.group.notComparable")}
              />
            </Group>
          )}
        </section>
      )}
    </div>
  );
}

export default function ChangesTab() {
  const { t } = useTranslation();
  const { investigation } = useCurrentInvestigation();
  const [params, setParams] = useSearchParams();
  const base = params.get("base") ?? "";
  const mode: DiffMode = params.get("mode") === "stored" ? "stored" : "current_rules";
  const lowConfidence = params.get("archive") === "1";
  const diff = useDiff(investigation.id, { base: base || undefined, mode, lowConfidence });

  const onChange = (key: "base" | "mode" | "archive", value: string) => {
    const next = new URLSearchParams(params);
    if (!value || (key === "mode" && value === "current_rules")) next.delete(key);
    else next.set(key, value);
    setParams(next, { replace: true });
  };

  const code = diff.error instanceof ApiError ? diff.error.code : undefined;
  if (code === "no_previous_scan") {
    return (
      <EmptyState
        icon={GitCompareArrows}
        title={t("changes.emptyTitle")}
        description={t("changes.emptyDescription")}
      />
    );
  }

  return (
    <div className="space-y-6">
      <Toolbar
        diff={diff.data}
        head={investigation}
        base={base}
        mode={mode}
        lowConfidence={lowConfidence}
        onChange={onChange}
      />
      {diff.isPending ? (
        <div className="space-y-3" role="status" aria-label={t("common.loading")}>
          <Skeleton className="h-6 w-2/3" />
          <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
            {Array.from({ length: 6 }, (_, index) => (
              <Skeleton key={index} className="h-[5.5rem]" />
            ))}
          </div>
          <Skeleton className="h-48" />
        </div>
      ) : diff.isError ? (
        code && code !== "investigation_not_finished" ? (
          <EmptyState
            icon={GitCompareArrows}
            title={t("changes.errorTitle")}
            description={t(`changes.errorCode.${code}` as never)}
          />
        ) : (
          <ErrorState onRetry={() => void diff.refetch()} />
        )
      ) : (
        <div aria-busy={diff.isPlaceholderData}>
          <DiffBody diff={diff.data} />
        </div>
      )}
    </div>
  );
}
