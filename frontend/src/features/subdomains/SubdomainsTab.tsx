import { createColumnHelper } from "@tanstack/react-table";
import { Archive, Download, Waypoints } from "lucide-react";
import { useCallback, useMemo } from "react";
import { useTranslation } from "react-i18next";
import { Link, useSearchParams } from "react-router-dom";

import { investigationPath } from "@/app/nav";
import {
  Badge,
  NameConfidenceBadge,
  SourceBadge,
  SubdomainStatusBadge,
} from "@/components/shared/badges";
import { ColumnPicker } from "@/components/shared/ColumnPicker";
import { DataTable } from "@/components/shared/DataTable";
import { EmptyState, ErrorState } from "@/components/shared/layout";
import { MonoValue } from "@/components/shared/MonoValue";
import { Button } from "@/components/ui/button";
import { Select } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { useCurrentInvestigation } from "@/features/investigations/context";
import { COLUMN_IDS, tableLayout, useColumns, type ColumnId } from "@/features/subdomains/columns";
import { DiscardedNames } from "@/features/subdomains/DiscardedNames";
import {
  HttpCell,
  ProbeCell,
  TechCell,
  TitleCell,
  TlsCell,
} from "@/features/subdomains/InspectionCells";
import { tlsState } from "@/lib/phase3";
import { WildcardNotice } from "@/features/subdomains/WildcardNotice";
import { useLanguage } from "@/i18n";
import { useFindings, useSubdomains } from "@/lib/api/hooks";
import { downloadCsv, toCsv } from "@/lib/csv";
import { SEVERITY_BADGE } from "@/lib/severity";
import { ACTIVE_SOURCES, sourceName } from "@/lib/sources";
import {
  CONFIDENCES,
  confidenceWeight,
  filterRows,
  findingWeight,
  isUnverified,
  noiseKey,
  SUBDOMAIN_STATUSES,
  toDiscarded,
  toRows,
  type SubdomainRow,
} from "@/lib/subdomains";
import { cn } from "@/lib/utils";

/** Values shown per cell before "+N"; search and CSV still cover all of them. */
const CELL_LIMIT = 4;
const column = createColumnHelper<SubdomainRow>();

function Values({ values, prefix }: { values: string[]; prefix?: string }) {
  const { t } = useTranslation();
  if (!values.length) return <span className="text-subtle">—</span>;
  const hidden = values.length - CELL_LIMIT;
  return (
    <ul className="space-y-1">
      {values.slice(0, CELL_LIMIT).map((value, index) => (
        <li key={`${index}:${value}`} className="flex gap-1.5">
          {prefix && index > 0 && (
            <span aria-hidden className="text-subtle">
              {prefix}
            </span>
          )}
          <MonoValue value={value} />
        </li>
      ))}
      {hidden > 0 && (
        <li className="text-xs text-subtle" title={values.slice(CELL_LIMIT).join("\n")}>
          {t("findings.moreItems", { total: hidden })}
        </li>
      )}
    </ul>
  );
}

export default function SubdomainsTab() {
  const { t } = useTranslation();
  const language = useLanguage();
  const { investigation, subdomain, tls } = useCurrentInvestigation();
  const chosen = useColumns();
  // "Not offered" and "undecided" are only known from the TLS facts.
  const tlsStates = useMemo(
    () => new Map(tls.hosts?.map((host) => [host.host, tlsState(host)] as const)),
    [tls.hosts],
  );
  const [params, setParams] = useSearchParams();
  const assets = useSubdomains(investigation.id);
  const findings = useFindings(investigation.id, { category: "subdomain" }, true);

  const rows = useMemo(
    () => toRows(assets.data ?? [], findings.data?.items ?? []),
    [assets.data, findings.data],
  );
  const sources = useMemo(() => [...new Set(rows.flatMap((row) => row.sources))].sort(), [rows]);
  // Filters live in the URL so a filtered view can be shared and survives reloads.
  const status = SUBDOMAIN_STATUSES.find((value) => value === params.get("status"));
  const source = sources.find((value) => value === params.get("source"));
  const confidence = CONFIDENCES.find((value) => value === params.get("confidence"));
  const unverifiedCount = useMemo(() => rows.filter(isUnverified).length, [rows]);
  // Asking for low confidence is asking for the hidden names.
  const unverified = params.get("unverified") === "1" || confidence === "low";
  const filtered = useMemo(
    () => filterRows(rows, { status, source, confidence, unverified }),
    [rows, status, source, confidence, unverified],
  );
  const discarded = useMemo(() => toDiscarded(subdomain.discarded?.names ?? []), [subdomain]);
  // The column would only be empty while unverified names are hidden.
  const showReasons = unverified && rows.some((row) => row.suspicious);

  const setFilter = (key: "status" | "source" | "confidence", value: string) => {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    setParams(next, { replace: true });
  };

  const setUnverified = (show: boolean) => {
    const next = new URLSearchParams(params);
    if (show) next.set("unverified", "1");
    else {
      next.delete("unverified");
      if (confidence === "low") next.delete("confidence");
    }
    setParams(next, { replace: true });
  };

  const reasonText = useCallback(
    // Scans made before reasons were recorded only flagged encoding leftovers.
    (row: SubdomainRow) => {
      const noise = row.suspicion ?? { reason: "encoding_leftover" as const };
      return t(noiseKey(noise), { name: noise.related });
    },
    [t],
  );

  const columns = useMemo(
    () => [
      column.accessor("name", {
        header: t("table.subdomain"),
        cell: (info) => (
          <div className="space-y-1">
            <MonoValue value={info.getValue()} />
            {isUnverified(info.row.original) && (
              // Says in words what the muted text only hints at.
              <p>
                <Badge className="border border-dashed bg-transparent">
                  <Archive className="size-3" aria-hidden />
                  {t("subdomains.archiveBadge")}
                </Badge>
              </p>
            )}
            {/* Tier 2 finds stand out even while the sources column is hidden. */}
            {info.row.original.sources.some((item) => ACTIVE_SOURCES.has(item)) && (
              <ul className="flex flex-wrap gap-1">
                {info.row.original.sources
                  .filter((item) => ACTIVE_SOURCES.has(item))
                  .map((item) => (
                    <li key={item}>
                      <SourceBadge source={item} />
                    </li>
                  ))}
              </ul>
            )}
          </div>
        ),
      }),
      ...(showReasons
        ? [
            column.accessor((row) => (row.suspicious ? reasonText(row) : ""), {
              id: "suspicion",
              header: t("subdomains.suspicious"),
              cell: (info) => {
                const row = info.row.original;
                if (!row.suspicious) return <span className="text-subtle">—</span>;
                const reason = reasonText(row);
                return (
                  <span
                    tabIndex={0}
                    title={reason}
                    className="group block rounded focus-visible:outline-2 focus-visible:outline-ring"
                  >
                    <Badge className="border border-dashed bg-transparent">
                      {row.suspicion
                        ? t(`noiseShort.${row.suspicion.reason}`)
                        : t("subdomains.suspicious")}
                    </Badge>
                    {/* Titles never show on keyboard focus, so the reason does. */}
                    <span className="sr-only group-focus:not-sr-only group-focus:mt-1 group-focus:block group-focus:text-xs group-focus:break-words">
                      {reason}
                    </span>
                  </span>
                );
              },
            }),
          ]
        : []),
      column.accessor((row) => t(`subdomainStatus.${row.status}`), {
        id: "status",
        header: t("table.status"),
        cell: (info) => <SubdomainStatusBadge status={info.row.original.status} />,
      }),
      column.accessor((row) => (row.confidence ? t(`nameConfidence.${row.confidence}`) : ""), {
        id: "confidence",
        header: t("table.confidence"),
        sortingFn: (a, b) => confidenceWeight(a.original) - confidenceWeight(b.original),
        sortDescFirst: true,
        cell: (info) => {
          const { confidence } = info.row.original;
          return confidence ? (
            <NameConfidenceBadge confidence={confidence} />
          ) : (
            <span className="text-subtle">—</span>
          );
        },
      }),
      column.accessor((row) => String(row.http?.status ?? ""), {
        id: "http",
        header: "HTTP",
        cell: (info) => <HttpCell row={info.row.original} />,
      }),
      column.accessor((row) => row.http?.title ?? "", {
        id: "title",
        header: t("columns.title"),
        cell: (info) => <TitleCell row={info.row.original} />,
      }),
      column.accessor(
        (row) =>
          row.tls
            ? [
                t(`tlsState.${tlsStates.get(row.name) ?? row.tls.status}`),
                ...row.tls.problems.map((problem) => t(`tlsProblem.${problem}`)),
              ].join(" ")
            : "",
        {
          id: "tls",
          header: "TLS",
          cell: (info) => (
            <TlsCell row={info.row.original} state={tlsStates.get(info.row.original.name)} />
          ),
        },
      ),
      column.accessor((row) => row.technologies.map((item) => item.name).join(" "), {
        id: "technologies",
        header: t("nav.technologies"),
        cell: (info) => <TechCell row={info.row.original} />,
      }),
      column.accessor((row) => (row.probe ? t(`probeVerdict.${row.probe}`) : ""), {
        id: "probe",
        header: t("columns.probe"),
        cell: (info) => <ProbeCell row={info.row.original} />,
      }),
      column.accessor((row) => [...row.a, ...row.aaaa].join(" "), {
        id: "addresses",
        header: "A / AAAA",
        cell: (info) => <Values values={[...info.row.original.a, ...info.row.original.aaaa]} />,
      }),
      column.accessor((row) => row.cname.join(" "), {
        id: "cname",
        header: "CNAME",
        cell: (info) => <Values values={info.row.original.cname} prefix="→" />,
      }),
      column.accessor((row) => row.sources.map((item) => sourceName(item, t)).join(" "), {
        id: "sources",
        header: t("table.sources"),
        sortingFn: (a, b) => a.original.sources.length - b.original.sources.length,
        cell: (info) => (
          <ul className="flex flex-wrap gap-1">
            {info.row.original.sources.map((item) => (
              <li key={item}>
                <SourceBadge source={item} />
              </li>
            ))}
          </ul>
        ),
      }),
      column.accessor((row) => row.findings.map((item) => item.rule_id).join(" "), {
        id: "findings",
        header: t("table.findings"),
        sortingFn: (a, b) => findingWeight(a.original) - findingWeight(b.original),
        sortDescFirst: true,
        cell: (info) => {
          const items = info.row.original.findings;
          if (!items.length) return <span className="text-subtle">—</span>;
          return (
            <ul className="flex flex-wrap gap-1">
              {items.map((finding) => {
                const label = `${t(`severity.${finding.severity}`)}: ${finding[`title_${language}`]}`;
                return (
                  <li key={finding.id}>
                    <Link
                      to={`${investigationPath(investigation.id, "findings")}?category=subdomain`}
                      title={label}
                      aria-label={label}
                      className={cn(
                        "inline-block rounded-md px-1.5 py-0.5 font-mono text-[11px] whitespace-nowrap focus-visible:outline-2 focus-visible:outline-ring",
                        SEVERITY_BADGE[finding.severity],
                      )}
                    >
                      {finding.rule_id}
                    </Link>
                  </li>
                );
              })}
            </ul>
          );
        },
      }),
    ],
    [t, language, investigation.id, showReasons, reasonText, tlsStates],
  );
  const shownColumns = useMemo(
    () =>
      columns.filter((item) => {
        // The name and the suspicion reason are not optional.
        const id = COLUMN_IDS.find((value) => value === item.id);
        return !id || chosen.visible.includes(id);
      }),
    [columns, chosen.visible],
  );
  const layout = tableLayout(chosen.visible, showReasons);
  const columnLabel: Record<ColumnId, string> = {
    status: t("table.status"),
    confidence: t("table.confidence"),
    http: t("columns.http"),
    title: t("columns.title"),
    tls: t("columns.tls"),
    technologies: t("nav.technologies"),
    probe: t("columns.probe"),
    addresses: "A / AAAA",
    cname: "CNAME",
    sources: t("table.sources"),
    findings: t("table.findings"),
  };

  const exportCsv = (visible: SubdomainRow[]) => {
    const header = [
      t("table.subdomain"),
      t("table.status"),
      t("table.confidence"),
      t("subdomains.suspicious"),
      t("subdomains.reason"),
      "A",
      "AAAA",
      "CNAME",
      t("table.sources"),
      t("table.findings"),
      t("columns.http"),
      t("columns.title"),
      t("columns.tls"),
      t("nav.technologies"),
      t("columns.probe"),
    ];
    const lines = visible.map((row) => [
      row.name,
      t(`subdomainStatus.${row.status}`),
      row.confidence ? t(`nameConfidence.${row.confidence}`) : "",
      t(row.suspicious ? "common.yes" : "common.no"),
      row.suspicious ? reasonText(row) : "",
      row.a.join(" "),
      row.aaaa.join(" "),
      row.cname.join(" "),
      row.sources.map((item) => sourceName(item, t)).join(" | "),
      row.findings.map((item) => item.rule_id).join(" "),
      String(row.http?.status ?? ""),
      row.http?.title ?? "",
      row.tls
        ? [
            t(`tlsState.${tlsStates.get(row.name) ?? row.tls.status}`),
            ...row.tls.problems.map((problem) => t(`tlsProblem.${problem}`)),
          ].join(" | ")
        : "",
      row.technologies
        .map((item) =>
          [item.name, item.version, item.source === "internetdb" && "(InternetDB)"]
            .filter(Boolean)
            .join(" "),
        )
        .join(" | "),
      row.probe ? t(`probeVerdict.${row.probe}`) : "",
    ]);
    downloadCsv(`${investigation.registrable_domain}-subdomains.csv`, toCsv([header, ...lines]));
  };

  if (assets.isPending) return <Skeleton className="h-96" />;
  if (assets.isError) return <ErrorState onRetry={() => void assets.refetch()} />;
  if (!rows.length && !discarded.length) {
    return (
      <EmptyState
        icon={Waypoints}
        title={t("subdomains.emptyTitle")}
        description={t(
          subdomain.counts ? "subdomains.emptyDescription" : "subdomains.notCollected",
        )}
      />
    );
  }

  return (
    <div className="space-y-4">
      <WildcardNotice wildcard={subdomain.wildcard} />
      {findings.isError && (
        <p role="alert" className="text-sm text-severity-medium">
          {t("subdomains.findingsUnavailable")}
        </p>
      )}
      <DataTable
        data={filtered}
        columns={shownColumns}
        template={layout.template}
        label={t("nav.subdomains")}
        minWidth={layout.minWidth}
        // Muted by colour, not opacity: all text stays at 6.9:1 or better (WCAG AA is
        // 4.5:1). The "Archive" badge carries the same meaning in words.
        rowClassName={(row) =>
          isUnverified(row) ? "text-secondary [--color-subtle:var(--color-secondary)]" : ""
        }
        toolbar={(visible) => (
          <>
            <Select
              aria-label={t("table.status")}
              value={status ?? ""}
              onChange={(event) => setFilter("status", event.target.value)}
            >
              <option value="">{t("subdomains.allStatuses")}</option>
              {SUBDOMAIN_STATUSES.map((value) => (
                <option key={value} value={value}>
                  {t(`subdomainStatus.${value}`)}
                </option>
              ))}
            </Select>
            <Select
              aria-label={t("table.confidence")}
              value={confidence ?? ""}
              onChange={(event) => setFilter("confidence", event.target.value)}
            >
              <option value="">{t("subdomains.allConfidences")}</option>
              {CONFIDENCES.map((value) => (
                <option key={value} value={value}>
                  {t(`nameConfidence.${value}`)}
                </option>
              ))}
            </Select>
            <Select
              aria-label={t("table.sources")}
              value={source ?? ""}
              onChange={(event) => setFilter("source", event.target.value)}
            >
              <option value="">{t("subdomains.allSources")}</option>
              {sources.map((value) => (
                <option key={value} value={value}>
                  {sourceName(value, t)}
                </option>
              ))}
            </Select>
            {unverifiedCount > 0 && (
              <label className="flex cursor-pointer items-center gap-2 text-sm">
                <input
                  type="checkbox"
                  role="switch"
                  checked={unverified}
                  onChange={(event) => setUnverified(event.target.checked)}
                  className="size-4 accent-primary focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
                />
                {t("subdomains.showUnverified", { total: unverifiedCount })}
              </label>
            )}
            <span className="ml-auto text-sm text-secondary tabular-nums" aria-live="polite">
              {t("common.showing", { total: rows.length, count: visible.length })}
            </span>
            <ColumnPicker
              options={COLUMN_IDS.map((id) => ({ id, label: columnLabel[id] }))}
              visible={chosen.visible}
              onToggle={chosen.toggle}
              onReset={chosen.reset}
            />
            <Button
              variant="outline"
              size="sm"
              onClick={() => exportCsv(visible)}
              disabled={!visible.length}
            >
              <Download aria-hidden />
              {t("subdomains.exportCsv")}
            </Button>
          </>
        )}
      />
      {discarded.length > 0 && <DiscardedNames names={discarded} />}
    </div>
  );
}
