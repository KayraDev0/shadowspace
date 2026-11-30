import { ArrowRight, X } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import { investigationPath } from "@/app/nav";
import { Badge, SeverityBadge, SourceBadge } from "@/components/shared/badges";
import { ACTIVE_SOURCES } from "@/lib/sources";
import { MonoValue } from "@/components/shared/MonoValue";
import { Button } from "@/components/ui/button";
import { useLanguage } from "@/i18n";
import type { Finding, GraphNode } from "@/lib/api/types";
import { formatDate, formatNumber } from "@/lib/format";

import { relatedSections } from "./model";

/** Shown in this order; anything else in `facts` is not displayed. */
const FACT_ORDER = [
  "status",
  "tls",
  "tls_problems",
  "http",
  "takeover",
  "asn",
  "organization",
  "provider",
  "provider_kind",
  "country",
  "ports",
  "cve_count",
  "subject_cn",
  "issuer",
  "not_after",
  "hosts",
  "wildcard",
  "validity",
  "problems",
  "priority",
  "category",
  "value",
] as const;
type FactKey = (typeof FACT_ORDER)[number];

/** Keys whose values are technical and shown in the mono font. */
const MONO: ReadonlySet<FactKey> = new Set(["asn", "ports", "subject_cn", "value"]);

export function useFactText() {
  const { t } = useTranslation();
  const language = useLanguage();
  return (key: FactKey, value: unknown): string => {
    const term = (prefix: string, raw: unknown) =>
      t(`${prefix}.${String(raw)}`, { defaultValue: String(raw) });
    switch (key) {
      case "status":
        return term("subdomainStatus", value);
      case "tls":
        return term("tlsState", value);
      case "tls_problems":
      case "problems":
        return (value as unknown[]).map((item) => term("tlsProblem", item)).join(", ");
      case "validity":
        return term("graph.validity", value);
      case "provider_kind":
        return term("providerKind", value);
      case "category":
        return term("techCategory", value);
      case "wildcard":
        return t(value ? "common.yes" : "common.no");
      case "not_after":
        return formatDate(String(value), language);
      case "ports":
        return (value as unknown[]).join(", ");
      case "hosts":
      case "cve_count":
        return formatNumber(Number(value), language);
      case "asn":
        return `AS${String(value)}`;
      case "takeover": {
        const takeover = value as { state?: string; service?: string | null };
        return [term("graph.badge", "takeover"), takeover.service].filter(Boolean).join(" · ");
      }
      default:
        return String(value);
    }
  };
}

export function NodeFacts({ node }: { node: GraphNode }) {
  const factText = useFactText();
  const { t } = useTranslation();
  const facts = node.facts ?? {};
  const shown = FACT_ORDER.filter((key) => {
    const value = facts[key];
    return value !== undefined && value !== null && !(Array.isArray(value) && !value.length);
  });
  if (!shown.length) return null;
  return (
    <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1.5 text-sm">
      {shown.map((key) => (
        <div key={key} className="contents">
          <dt className="text-secondary">{t(`graph.fact.${key}`)}</dt>
          <dd className={MONO.has(key) ? "font-mono text-[13px] break-all" : "break-words"}>
            {factText(key, facts[key])}
          </dd>
        </div>
      ))}
    </dl>
  );
}

export function NodePanel({
  node,
  investigationId,
  findings,
  connections,
  onClose,
  onToggleGroup,
}: {
  node: GraphNode;
  investigationId: string;
  /** This node's findings, most severe first. */
  findings: Finding[];
  connections: number;
  onClose: () => void;
  onToggleGroup: (node: GraphNode) => void;
}) {
  const { t } = useTranslation();
  const language = useLanguage();
  const number = (value: number) => formatNumber(value, language);
  const group = node.group;
  const findingsPath = investigationPath(investigationId, "findings");

  return (
    <aside aria-label={t("graph.panel.label")} className="flex h-full flex-col overflow-hidden">
      <header className="flex items-start gap-2 border-b p-4">
        <div className="min-w-0 flex-1 space-y-2">
          <div className="flex flex-wrap items-center gap-1.5">
            <Badge>{t(`graph.kind.${node.kind}`)}</Badge>
            {node.severity && <SeverityBadge severity={node.severity} />}
            {(node.badges ?? []).map((badge) =>
              ACTIVE_SOURCES.has(badge) ? (
                <SourceBadge
                  key={badge}
                  source={badge}
                  label={t(`graph.badge.${badge}`, { defaultValue: badge })}
                />
              ) : (
                <Badge
                  key={badge}
                  className={
                    badge === "takeover"
                      ? "bg-severity-critical/12 text-severity-critical-text"
                      : undefined
                  }
                >
                  {t(`graph.badge.${badge}`, { defaultValue: badge })}
                </Badge>
              ),
            )}
          </div>
          {group ? (
            <p className="font-medium break-all">{node.label || t("graph.groupKind.rest")}</p>
          ) : (
            <MonoValue value={node.facts?.value ? String(node.facts.value) : node.label} />
          )}
        </div>
        <Button variant="ghost" size="sm" onClick={onClose} aria-label={t("graph.panel.close")}>
          <X className="size-4" aria-hidden />
        </Button>
      </header>

      <div className="flex-1 space-y-5 overflow-y-auto p-4">
        {group && (
          <section className="space-y-2 text-sm">
            <p className="text-secondary">{t(`graph.groupKind.${group.kind}`)}</p>
            <p>{t("graph.panel.size", { total: number(group.size) })}</p>
            <div>
              <h3 className="text-xs font-medium text-subtle uppercase">
                {t("graph.panel.members")}
              </h3>
              <ul className="mt-1 space-y-0.5 font-mono text-[13px] text-secondary">
                {group.sample.map((name) => (
                  <li key={name} className="break-all">
                    {name}
                  </li>
                ))}
              </ul>
            </div>
          </section>
        )}
        {(group || node.member_of) && (
          <Button variant="outline" size="sm" onClick={() => onToggleGroup(node)}>
            {t(group ? "graph.panel.expand" : "graph.panel.collapse")}
          </Button>
        )}

        {!group && (
          <section className="space-y-2">
            <h3 className="text-xs font-medium text-subtle uppercase">
              {t("graph.panel.properties")}
            </h3>
            <NodeFacts node={node} />
            <p className="text-sm text-secondary">
              {t("graph.panel.connections")}:{" "}
              <span className="tabular-nums">{number(connections)}</span>
            </p>
          </section>
        )}

        {!group && (
          <section className="space-y-2">
            <h3 className="text-xs font-medium text-subtle uppercase">
              {t("graph.panel.findings")}
            </h3>
            {findings.length ? (
              <ul className="space-y-1.5">
                {findings.map((finding) => (
                  <li key={finding.id}>
                    <Link
                      to={{ pathname: findingsPath, hash: `finding-${finding.id}` }}
                      title={t("graph.panel.openFinding")}
                      className="flex items-start gap-2 rounded-md border p-2 text-sm hover:!border-border-hover focus-visible:outline-2 focus-visible:outline-ring"
                    >
                      <SeverityBadge severity={finding.severity} />
                      <span className="min-w-0 flex-1">{finding[`title_${language}`]}</span>
                      <ArrowRight className="mt-0.5 size-3.5 shrink-0 text-subtle" aria-hidden />
                    </Link>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-sm text-secondary">{t("graph.panel.noFindings")}</p>
            )}
          </section>
        )}

        <section className="space-y-2">
          <h3 className="text-xs font-medium text-subtle uppercase">{t("graph.panel.related")}</h3>
          <ul className="flex flex-wrap gap-2">
            {relatedSections(node).map((section) => (
              <li key={section}>
                <Button asChild variant="outline" size="sm">
                  <Link to={investigationPath(investigationId, section)}>
                    {t(`nav.${section}`)}
                  </Link>
                </Button>
              </li>
            ))}
          </ul>
        </section>
      </div>
    </aside>
  );
}
