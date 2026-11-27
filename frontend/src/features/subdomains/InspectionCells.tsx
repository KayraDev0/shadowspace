/** Cells for what Tier 1 saw of a name. "No answer" is a state, never an error. */
import { useTranslation } from "react-i18next";

import { Badge } from "@/components/shared/badges";
import { TLS_PROBLEMS, tlsState, type TlsState } from "@/lib/phase3";
import { SEVERITY_BADGE } from "@/lib/severity";
import type { SubdomainRow } from "@/lib/subdomains";
import { cn } from "@/lib/utils";

const TECH_LIMIT = 3;
const empty = <span className="text-subtle">—</span>;

export function HttpCell({ row }: { row: SubdomainRow }) {
  const { t } = useTranslation();
  if (!row.http) return empty;
  if (!row.http.reachable) {
    return (
      <Badge>
        {t(row.http.portsUnavailable ? "webTab.portsUnavailable" : "tlsState.unreachable")}
      </Badge>
    );
  }
  return row.http.status === null ? (
    empty
  ) : (
    <span className="font-mono text-[13px] tabular-nums">{row.http.status}</span>
  );
}

export function TitleCell({ row }: { row: SubdomainRow }) {
  const title = row.http?.title;
  return title ? (
    <span className="line-clamp-2 break-words" title={title}>
      {title}
    </span>
  ) : (
    empty
  );
}

/** `state`: what the TLS facts say beyond the status kept on the asset. */
export function TlsCell({ row, state }: { row: SubdomainRow; state?: TlsState }) {
  const { t } = useTranslation();
  if (!row.tls) return empty;
  const { status, problems } = row.tls;
  if (status !== "ok") {
    return <Badge>{t(`tlsState.${state ?? tlsState({ host: row.name, status })}`)}</Badge>;
  }
  if (!problems.length) {
    return <Badge className="bg-emerald-500/12 text-emerald-400">{t("ssl.noProblem")}</Badge>;
  }
  return (
    <ul className="flex flex-wrap gap-1">
      {problems.map((problem) => (
        <li key={problem}>
          <Badge className={SEVERITY_BADGE[TLS_PROBLEMS[problem]]}>
            {t(`tlsProblem.${problem}`)}
          </Badge>
        </li>
      ))}
    </ul>
  );
}

export function TechCell({ row }: { row: SubdomainRow }) {
  const { t } = useTranslation();
  const items = row.technologies;
  if (!items.length) return empty;
  const label = (item: (typeof items)[number]) =>
    [item.name, item.version].filter(Boolean).join(" ");
  const hidden = items.slice(TECH_LIMIT);
  return (
    <ul className="flex flex-wrap gap-1">
      {items.slice(0, TECH_LIMIT).map((item) => {
        const fromAddress = item.source === "internetdb";
        return (
          <li key={`${item.source}:${label(item)}`}>
            <Badge
              className={cn("break-all", fromAddress && "border border-dashed bg-transparent")}
            >
              <span title={t(fromAddress ? "columns.fromAddress" : "columns.fromHttp")}>
                {label(item)}
                {/* The dashed border alone would say nothing to a screen reader. */}
                {fromAddress && <span className="sr-only"> ({t("columns.fromAddress")})</span>}
              </span>
            </Badge>
          </li>
        );
      })}
      {hidden.length > 0 && (
        <li className="text-xs text-subtle" title={hidden.map(label).join("\n")}>
          {t("findings.moreItems", { total: hidden.length })}
        </li>
      )}
    </ul>
  );
}

export function ProbeCell({ row }: { row: SubdomainRow }) {
  const { t } = useTranslation();
  return row.probe ? <Badge>{t(`probeVerdict.${row.probe}`)}</Badge> : empty;
}
