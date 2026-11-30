import { Info, TriangleAlert } from "lucide-react";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";

import type { DiffOut } from "@/lib/api/types";

function Notice({
  title,
  tone = "neutral",
  children,
}: {
  title: string;
  tone?: "neutral" | "warning";
  children: ReactNode;
}) {
  const Icon = tone === "warning" ? TriangleAlert : Info;
  return (
    <section
      role="note"
      className="flex gap-3 rounded-lg border bg-surface px-4 py-3 text-sm break-inside-avoid"
    >
      <Icon
        className={
          tone === "warning"
            ? "mt-0.5 size-4 shrink-0 text-severity-medium"
            : "mt-0.5 size-4 shrink-0 text-secondary"
        }
        aria-hidden
      />
      <div className="min-w-0 space-y-2">
        <h3 className="font-medium">{title}</h3>
        <div className="space-y-2 text-secondary">{children}</div>
      </div>
    </section>
  );
}

/** Method warning: the same sentence the summary ends with, explained. */
export function MethodNotice({ known, changed }: { known: boolean; changed: string[] }) {
  const { t } = useTranslation();
  if (known && !changed.length) return null;
  if (!known) {
    return <Notice title={t("changes.method.unknownTitle")}>{t("changes.method.unknown")}</Notice>;
  }
  const sources = changed
    .map((name) => t(`collectors.${name}` as never, { defaultValue: name }))
    .join(", ");
  return (
    <Notice title={t("changes.method.changedTitle")}>
      {t("changes.method.changed", { sources })}
    </Notice>
  );
}

/** The allowed tier is a limit too, but a change in it gets a notice of its own. */
const TIER_SETTING = "ALLOWED_TIER";

const hasScopeRows = (scope: DiffOut["scope"]) =>
  scope.limits.filter((limit) => limit.setting !== TIER_SETTING).length +
    scope.coverage.length +
    scope.sources.length >
  0;

/** One scan used Tier 2: names only it can find are "not comparable", not new or gone. */
export function TierNotice({ scope }: { scope: DiffOut["scope"] }) {
  const { t } = useTranslation();
  const tier = scope.limits.find((limit) => limit.setting === TIER_SETTING);
  if (!tier) return null;
  return (
    <Notice title={t("changes.scope.tierTitle")} tone="warning">
      <p>{t("changes.scope.tier")}</p>
      <p className="font-mono text-xs text-foreground">
        {t("changes.scope.tierValue", {
          before: String(tier.base ?? 1),
          after: String(tier.head ?? 1),
        })}
      </p>
    </Notice>
  );
}

/** Scope and matching caveats shown above everything else. */
export function ScopeNotices({ diff }: { diff: DiffOut }) {
  const { t } = useTranslation();
  const { scope } = diff;
  const unset = t("changes.scope.unset");
  const arrow = (before: string, after: string) => t("changes.scope.arrow", { before, after });
  const coverage = (items: DiffOut["scope"]["coverage"][number]["base"]) =>
    items.length
      ? items.map((item) => `${item.selected}/${item.at_least ? "≥" : ""}${item.total}`).join(", ")
      : unset;

  return (
    <div className="space-y-3">
      <TierNotice scope={scope} />
      {hasScopeRows(scope) && (
        <Notice title={t("changes.scope.title")} tone="warning">
          <p>{t("changes.scope.description")}</p>
          <dl className="grid gap-x-6 gap-y-1 text-xs sm:grid-cols-[auto_1fr]">
            {scope.limits
              .filter((limit) => limit.setting !== TIER_SETTING)
              .map((limit) => (
                <div key={limit.setting} className="contents">
                  <dt className="font-mono text-foreground">{limit.setting}</dt>
                  <dd className="font-mono">
                    {arrow(String(limit.base ?? unset), String(limit.head ?? unset))}
                  </dd>
                </div>
              ))}
            {scope.sources.map((source) => (
              <div key={source.collector} className="contents">
                <dt className="text-foreground">
                  {t(`collectors.${source.collector}` as never, { defaultValue: source.collector })}
                </dt>
                <dd>
                  {arrow(
                    t(`changes.sourceState.${source.base}`),
                    t(`changes.sourceState.${source.head}`),
                  )}
                </dd>
              </div>
            ))}
            {scope.coverage.map((item) => (
              <div key={item.category} className="contents">
                <dt className="text-foreground">
                  {t("changes.scope.coverage")} · {t(`category.${item.category}` as never)}
                </dt>
                <dd className="font-mono">{arrow(coverage(item.base), coverage(item.head))}</dd>
              </div>
            ))}
          </dl>
        </Notice>
      )}
      <MethodNotice known={scope.method_known} changed={scope.method_changed} />
      {(diff.matching === "names" || diff.matching === "mixed") && (
        <Notice title={t("changes.compare")}>{t("changes.matching.names")}</Notice>
      )}
      {diff.mode === "stored" &&
        !(diff.ruleset.base_matches_stored && diff.ruleset.head_matches_stored) && (
          <Notice title={t("changes.mode.stored")}>{t("changes.ruleset.old")}</Notice>
        )}
    </div>
  );
}
