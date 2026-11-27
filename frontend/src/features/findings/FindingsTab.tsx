import { ShieldCheck } from "lucide-react";
import { useTranslation } from "react-i18next";
import { useEffect } from "react";
import { useLocation, useSearchParams } from "react-router-dom";

import { FindingCard } from "@/components/shared/FindingCard";
import { SeverityBadge } from "@/components/shared/badges";
import { EmptyState, ErrorState } from "@/components/shared/layout";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { useCurrentInvestigation } from "@/features/investigations/context";
import { useFindings } from "@/lib/api/hooks";
import { CATEGORIES } from "@/lib/categories";
import { SEVERITIES, totalFindings } from "@/lib/severity";
import { cn } from "@/lib/utils";

function FilterButton({
  active,
  onClick,
  children,
}: {
  active: boolean;
  onClick: () => void;
  children: React.ReactNode;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      aria-pressed={active}
      className={cn(
        "flex h-8 items-center rounded-md border px-2.5 text-sm focus-visible:outline-2 focus-visible:outline-ring",
        active
          ? "!border-primary text-foreground"
          : "text-secondary hover:!border-border-hover hover:text-foreground",
      )}
    >
      {children}
    </button>
  );
}

export default function FindingsTab() {
  const { t } = useTranslation();
  const { investigation } = useCurrentInvestigation();
  const [params, setParams] = useSearchParams();
  // Filters live in the URL so a filtered view can be shared and survives reloads.
  const severity = SEVERITIES.find((value) => value === params.get("severity"));
  const category = CATEGORIES.find((value) => value === params.get("category"));
  const findings = useFindings(investigation.id, { severity, category }, true);
  // `#finding-<id>` (from the graph): bring that card into view once the list is there.
  const { hash } = useLocation();
  const target = hash.startsWith("#finding-") ? hash.slice("#finding-".length) : null;
  const loaded = Boolean(findings.data);
  useEffect(() => {
    if (!target || !loaded) return;
    const card = document.getElementById(`finding-${target}`);
    card?.scrollIntoView({ block: "start" });
    card?.focus({ preventScroll: true });
  }, [target, loaded]);

  const setFilter = (key: "severity" | "category", value: string | undefined) => {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    setParams(next, { replace: true });
  };
  const counts = investigation.finding_counts;

  return (
    <div className="space-y-4">
      <div className="space-y-2">
        <div role="group" aria-label={t("findings.severity")} className="flex flex-wrap gap-2">
          <FilterButton active={!severity} onClick={() => setFilter("severity", undefined)}>
            {t("findings.all")}
            <span className="ml-1.5 tabular-nums">{totalFindings(counts)}</span>
          </FilterButton>
          {SEVERITIES.map((value) => (
            <FilterButton
              key={value}
              active={severity === value}
              onClick={() => setFilter("severity", severity === value ? undefined : value)}
            >
              <SeverityBadge severity={value} count={counts[value] ?? 0} />
            </FilterButton>
          ))}
        </div>
        <div role="group" aria-label={t("findings.category")} className="flex flex-wrap gap-2">
          <FilterButton active={!category} onClick={() => setFilter("category", undefined)}>
            {t("findings.all")}
          </FilterButton>
          {CATEGORIES.map((value) => (
            <FilterButton
              key={value}
              active={category === value}
              onClick={() => setFilter("category", category === value ? undefined : value)}
            >
              {t(`category.${value}`)}
            </FilterButton>
          ))}
        </div>
      </div>

      {findings.isPending ? (
        <Skeleton className="h-60" />
      ) : findings.isError ? (
        <ErrorState onRetry={() => void findings.refetch()} />
      ) : findings.data.items.length === 0 ? (
        <EmptyState
          icon={ShieldCheck}
          title={t("findings.emptyTitle")}
          description={t(
            severity || category ? "findings.emptyFiltered" : "overview.noFindingsDescription",
          )}
          action={
            (severity || category) && (
              <Button variant="outline" size="sm" onClick={() => setParams({}, { replace: true })}>
                {t("findings.clear")}
              </Button>
            )
          }
        />
      ) : (
        <div className="space-y-3">
          {findings.data.items.map((finding) => (
            <FindingCard key={finding.id} finding={finding} highlighted={finding.id === target} />
          ))}
        </div>
      )}
    </div>
  );
}
