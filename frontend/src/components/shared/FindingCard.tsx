import { ChevronDown, ExternalLink } from "lucide-react";
import { memo } from "react";
import { useTranslation } from "react-i18next";

import { Badge, SeverityBadge } from "@/components/shared/badges";
import { FindingEvidence } from "@/components/shared/FindingEvidence";
import { useLanguage } from "@/i18n";
import type { Finding } from "@/lib/api/types";
import { formatEvidence } from "@/lib/format";
import { isHighlightedEvidence } from "@/lib/phase3";
import { SEVERITY_COLOR } from "@/lib/severity";
import { cn } from "@/lib/utils";

/** List items shown per evidence entry; the Subdomains page has the complete lists. */
const EVIDENCE_LIMIT = 20;

export const FindingCard = memo(function FindingCard({
  finding,
  highlighted = false,
}: {
  finding: Finding;
  /** Opened from a link (e.g. the graph's side panel). */
  highlighted?: boolean;
}) {
  const { t } = useTranslation();
  const language = useLanguage();
  // `affected_asset_ids` places the finding in the graph; it means nothing to a reader.
  const evidence = Object.entries(finding.evidence).filter(
    ([key]) => key !== "affected_asset_ids" && !isHighlightedEvidence(key),
  );

  return (
    <article
      id={`finding-${finding.id}`}
      tabIndex={highlighted ? -1 : undefined}
      className={cn(
        "scroll-mt-20 rounded-lg border border-l-2 bg-surface p-5 outline-none",
        highlighted && "ring-2 ring-primary",
      )}
      style={{ borderLeftColor: SEVERITY_COLOR[finding.severity] }}
    >
      <div className="flex flex-wrap items-center gap-2">
        <SeverityBadge severity={finding.severity} />
        <Badge>{t(`confidence.${finding.confidence}`)}</Badge>
        <span className="font-mono text-xs text-subtle">{finding.rule_id}</span>
      </div>
      <h3 className="mt-3 font-medium">{finding[`title_${language}`]}</h3>
      <div className="mt-3 grid gap-4 text-sm lg:grid-cols-2">
        <div>
          <h4 className="text-xs font-medium text-subtle uppercase">{t("findings.why")}</h4>
          <p className="mt-1 text-secondary">{finding[`explanation_${language}`]}</p>
        </div>
        <div>
          <h4 className="text-xs font-medium text-subtle uppercase">{t("findings.fix")}</h4>
          <p className="mt-1 break-words text-secondary">{finding[`remediation_${language}`]}</p>
        </div>
      </div>
      <FindingEvidence finding={finding} />
      <details className="group mt-4 text-sm">
        <summary className="flex w-fit cursor-pointer list-none items-center gap-1 rounded text-secondary hover:text-foreground focus-visible:outline-2 focus-visible:outline-ring">
          <ChevronDown
            className="size-4 transition-transform group-open:rotate-180 motion-reduce:transition-none"
            aria-hidden
          />
          {t("findings.evidence")}
        </summary>
        <div className="mt-3 space-y-3 rounded-md border bg-background p-3">
          {evidence.map(([key, value]) => (
            <div key={key}>
              <p className="font-mono text-xs text-subtle">{key}</p>
              <pre className="mt-0.5 font-mono text-[13px] break-all whitespace-pre-wrap">
                {formatEvidence(Array.isArray(value) ? value.slice(0, EVIDENCE_LIMIT) : value)}
              </pre>
              {Array.isArray(value) && value.length > EVIDENCE_LIMIT && (
                <p className="mt-1 text-xs text-subtle">
                  {t("findings.moreItems", { total: value.length - EVIDENCE_LIMIT })}
                </p>
              )}
            </div>
          ))}
          {finding.references && finding.references.length > 0 && (
            <ul className="space-y-1 border-t pt-3" aria-label={t("findings.references")}>
              {finding.references.map((url) => (
                <li key={url}>
                  <a
                    href={url}
                    target="_blank"
                    rel="noreferrer noopener"
                    className="inline-flex items-center gap-1 break-all text-primary hover:underline"
                  >
                    {url}
                    <ExternalLink className="size-3 shrink-0" aria-hidden />
                  </a>
                </li>
              ))}
            </ul>
          )}
        </div>
      </details>
    </article>
  );
});
