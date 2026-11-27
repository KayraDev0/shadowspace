import { Search } from "lucide-react";
import { useTranslation } from "react-i18next";

import { SeverityBadge } from "@/components/shared/badges";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import type { NodeKind, Severity } from "@/lib/api/types";
import { SEVERITIES } from "@/lib/severity";
import { cn } from "@/lib/utils";

import { DEFAULT_FILTERS, isDefaultFilters, type GraphFilters as Filters } from "./model";

function Chip({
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
      aria-pressed={active}
      onClick={onClick}
      className={cn(
        "flex h-7 items-center rounded-md border px-2 text-xs focus-visible:outline-2 focus-visible:outline-ring",
        active
          ? "!border-primary text-foreground"
          : "text-secondary hover:!border-border-hover hover:text-foreground",
      )}
    >
      {children}
    </button>
  );
}

function Toggle({
  checked,
  onChange,
  label,
}: {
  checked: boolean;
  onChange: (value: boolean) => void;
  label: string;
}) {
  return (
    <label className="flex cursor-pointer items-center gap-2 text-sm text-secondary hover:text-foreground">
      <input
        type="checkbox"
        checked={checked}
        onChange={(event) => onChange(event.target.checked)}
        className="size-4 accent-[var(--color-primary)]"
      />
      {label}
    </label>
  );
}

function toggled<T>(set: ReadonlySet<T>, value: T): Set<T> {
  const next = new Set(set);
  if (next.has(value)) next.delete(value);
  else next.add(value);
  return next;
}

export function GraphFilters({
  filters,
  onFilters,
  kinds,
  withFindings,
  onWithFindings,
  archive,
  onArchive,
  groupIp,
  onGroupIp,
  showChanges,
  onShowChanges,
}: {
  filters: Filters;
  onFilters: (filters: Filters) => void;
  /** Kinds present in the graph; only these get a chip. */
  kinds: readonly NodeKind[];
  withFindings: boolean;
  onWithFindings: (value: boolean) => void;
  archive: boolean;
  onArchive: (value: boolean) => void;
  groupIp: boolean;
  onGroupIp: (value: boolean) => void;
  showChanges: boolean;
  onShowChanges: (value: boolean) => void;
}) {
  const { t } = useTranslation();
  const filtered = !isDefaultFilters(filters);
  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center gap-3">
        <div className="relative w-full sm:w-64">
          <Search
            className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-subtle"
            aria-hidden
          />
          <Input
            type="search"
            value={filters.search}
            onChange={(event) => onFilters({ ...filters, search: event.target.value })}
            placeholder={t("graph.search")}
            aria-label={t("graph.search")}
            className="pl-8"
          />
        </div>
        <Toggle checked={withFindings} onChange={onWithFindings} label={t("graph.onlyFindings")} />
        <Toggle checked={archive} onChange={onArchive} label={t("graph.showArchive")} />
        <Toggle checked={groupIp} onChange={onGroupIp} label={t("graph.groupIp")} />
        <Toggle checked={showChanges} onChange={onShowChanges} label={t("graph.showChanges")} />
        {filtered && (
          <Button variant="ghost" size="sm" onClick={() => onFilters(DEFAULT_FILTERS)}>
            {t("graph.clear")}
          </Button>
        )}
      </div>
      <div role="group" aria-label={t("graph.kinds")} className="flex flex-wrap gap-1.5">
        {kinds.map((kind) => (
          <Chip
            key={kind}
            // Pressed: drawn. TXT records start unpressed.
            active={!filters.hiddenKinds.has(kind)}
            onClick={() =>
              onFilters({ ...filters, hiddenKinds: toggled(filters.hiddenKinds, kind) })
            }
          >
            {t(`graph.kind.${kind}`)}
          </Chip>
        ))}
      </div>
      <div role="group" aria-label={t("graph.severities")} className="flex flex-wrap gap-1.5">
        {SEVERITIES.map((severity: Severity) => (
          <Chip
            key={severity}
            active={filters.severities.has(severity)}
            onClick={() =>
              onFilters({ ...filters, severities: toggled(filters.severities, severity) })
            }
          >
            <SeverityBadge severity={severity} />
          </Chip>
        ))}
      </div>
    </div>
  );
}
