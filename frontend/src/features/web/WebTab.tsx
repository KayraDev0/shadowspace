import { createColumnHelper } from "@tanstack/react-table";
import { Check, Minus, ShieldCheck, X } from "lucide-react";
import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";

import { Badge } from "@/components/shared/badges";
import { DataTable } from "@/components/shared/DataTable";
import { WildcardDefaultBadge } from "@/components/shared/hosts";
import { PartialNotice } from "@/components/shared/PartialNotice";
import { EmptyState } from "@/components/shared/layout";
import { MonoValue } from "@/components/shared/MonoValue";
import { Card, CardTitle } from "@/components/ui/card";
import { HostDetail } from "@/features/web/HostDetail";
import { useCurrentInvestigation } from "@/features/investigations/context";
import type { WebHost } from "@/lib/api/facts";
import type { Severity } from "@/lib/api/types";
import { WEB_COLUMNS, webCell, webSummary, type WebColumn } from "@/lib/phase3";
import { cn } from "@/lib/utils";

const column = createColumnHelper<WebHost>();

/** The severity of the rule behind a column; no rule judges two of them. */
const FAIL_COLOR: Record<WebColumn, `text-severity-${Severity}${"" | "-text"}` | "text-secondary"> =
  {
    https_redirect: "text-severity-medium",
    hsts: "text-severity-low-text",
    csp: "text-severity-low-text",
    frame: "text-severity-low-text",
    nosniff: "text-secondary",
    referrer: "text-secondary",
    permissions: "text-secondary",
    cookies: "text-severity-low-text",
    security_txt: "text-secondary",
  };

function Cell({ host, name }: { host: WebHost; name: WebColumn }) {
  const { t } = useTranslation();
  const cell = webCell(host, name);
  const state = cell.pass === null ? "unjudged" : cell.pass ? "pass" : "fail";
  const detail = [cell.value, cell.note && t(`webTab.note.${cell.note}`)]
    .filter(Boolean)
    .join(" · ");
  const label = `${t(`webColumn.${name}`)}: ${t(`webTab.cell.${state}`)}${detail ? ` · ${detail}` : ""}`;
  const Icon = cell.pass === null ? Minus : cell.pass ? Check : X;
  return (
    <span
      role="img"
      aria-label={label}
      title={label}
      className={cn(
        "inline-grid size-6 place-items-center rounded-md",
        cell.pass === null
          ? "text-subtle"
          : cell.pass
            ? "bg-emerald-500/12 text-emerald-400"
            : cn(
                "bg-elevated",
                // No HTTPS at all is the high finding, not the missing redirect.
                cell.note === "no_https" ? "text-severity-high" : FAIL_COLOR[name],
              ),
      )}
    >
      <Icon className="size-3.5" aria-hidden />
    </span>
  );
}

export default function WebTab() {
  const { t } = useTranslation();
  const { investigation, web } = useCurrentInvestigation();
  const [selected, setSelected] = useState<string>();
  const hosts = useMemo(() => web.hosts ?? [], [web.hosts]);
  const answered = useMemo(() => hosts.filter((host) => host.reachable), [hosts]);
  const silent = useMemo(() => hosts.filter((host) => !host.reachable), [hosts]);
  const open = hosts.find((host) => host.host === selected);

  const columns = useMemo(
    () => [
      column.accessor("host", {
        header: t("table.host"),
        cell: (info) => (
          <div className="space-y-1">
            {/* The row is clickable; this button is the keyboard way in. */}
            <button
              type="button"
              onClick={() => setSelected(info.getValue())}
              aria-haspopup="dialog"
              className="rounded text-left font-mono text-[13px] break-all hover:text-primary focus-visible:outline-2 focus-visible:outline-ring"
            >
              {info.getValue()}
            </button>
            {info.row.original.wildcard_default && (
              <p>
                <WildcardDefaultBadge />
              </p>
            )}
          </div>
        ),
      }),
      ...WEB_COLUMNS.map((name) =>
        column.accessor((row) => Number(webCell(row, name).pass ?? -1), {
          id: name,
          // Short enough to fit; upper-cased by CSS, where Turkish rules would make "NOSNİFF".
          header: () => (
            <span
              lang={name === "cookies" || name === "https_redirect" ? undefined : "en"}
              title={t(`webColumn.${name}`)}
              aria-label={t(`webColumn.${name}`)}
            >
              {t(`webHeader.${name}`)}
            </span>
          ),
          cell: (info) => <Cell host={info.row.original} name={name} />,
        }),
      ),
    ],
    [t],
  );

  if (!hosts.length) {
    return (
      <EmptyState
        icon={ShieldCheck}
        title={t("webTab.emptyTitle")}
        description={t(web.hosts ? "webTab.emptyDescription" : "common.notCollected")}
      />
    );
  }

  return (
    <div className="space-y-6">
      <PartialNotice collectors={investigation.collectors} name="http" />
      <Card>
        <CardTitle className="mb-3">{t("webTab.summary")}</CardTitle>
        <ul className="grid gap-x-6 gap-y-3 text-sm sm:grid-cols-2 xl:grid-cols-3">
          {webSummary(hosts).map(({ column: name, passing, judged }) => (
            <li key={name}>
              <p className="font-medium">{t(`webColumn.${name}`)}</p>
              <p className="text-secondary">
                {judged
                  ? t(`webSummaryText.${name}`, { judged, passing })
                  : t("webTab.nothingJudged")}
              </p>
            </li>
          ))}
        </ul>
      </Card>

      {answered.length > 0 ? (
        <section className="space-y-3">
          <p className="flex flex-wrap items-center gap-x-4 gap-y-1 text-sm text-secondary">
            <span>✓ {t("webTab.cell.pass")}</span>
            <span>✗ {t("webTab.cell.fail")}</span>
            <span>— {t("webTab.cell.unjudged")}</span>
            <span>{t("webTab.legendHint")}</span>
          </p>
          <DataTable
            data={answered}
            columns={columns}
            template="minmax(10.5rem,2fr) repeat(9, minmax(4.4rem,1fr))"
            minWidth="58rem"
            label={t("webTab.matrix")}
            onRowClick={(host) => setSelected(host.host)}
          />
        </section>
      ) : (
        <p className="rounded-lg border bg-surface px-4 py-3 text-sm text-secondary">
          {t("webTab.noneAnswered")}
        </p>
      )}

      {silent.length > 0 && (
        <section className="space-y-3">
          <div>
            <h2 className="font-medium">{t("webTab.silentTitle", { total: silent.length })}</h2>
            <p className="text-sm text-secondary">{t("webTab.silentNote")}</p>
          </div>
          <ul className="grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-3">
            {silent.map((host) => (
              <li
                key={host.host}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border bg-surface px-4 py-2.5"
              >
                <MonoValue value={host.host} className="text-secondary" />
                <Badge>
                  {t(host.ports_unavailable ? "webTab.portsUnavailable" : "tlsState.unreachable")}
                </Badge>
              </li>
            ))}
          </ul>
        </section>
      )}
      {open && <HostDetail host={open} onClose={() => setSelected(undefined)} />}
    </div>
  );
}
