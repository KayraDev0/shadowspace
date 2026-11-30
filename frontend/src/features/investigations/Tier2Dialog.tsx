import { ShieldAlert, TriangleAlert } from "lucide-react";
import { useId, useState } from "react";
import { useTranslation } from "react-i18next";

import { ConfirmDialog } from "@/components/shared/ConfirmDialog";
import { useLanguage } from "@/i18n";
import type { Tier2Estimate } from "@/lib/api/types";
import { formatDuration, formatNumber } from "@/lib/format";

/**
 * What a Tier 2 scan will do, and the consent box that has to be ticked before it can start.
 * The API checks the consent, the verification and the tier again.
 */
export function Tier2Dialog({
  open,
  onOpenChange,
  domain,
  estimate,
  starting,
  onConfirm,
  unverified = false,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  domain: string;
  estimate: Tier2Estimate | null | undefined;
  starting: boolean;
  onConfirm: () => void;
  /** No ownership verification covers the domain (TIER2_REQUIRE_VERIFICATION=false). */
  unverified?: boolean;
}) {
  const { t } = useTranslation();
  const language = useLanguage();
  const consentId = useId();
  const [consent, setConsent] = useState(false);
  const number = (value: number) => formatNumber(value, language);
  const duration = (seconds: number) => formatDuration(seconds, t);

  const change = (next: boolean) => {
    // A new opening always asks again.
    if (!next) setConsent(false);
    onOpenChange(next);
  };

  return (
    <ConfirmDialog
      open={open}
      onOpenChange={change}
      icon={<ShieldAlert className="mt-0.5 size-5 shrink-0 text-severity-medium" aria-hidden />}
      title={t("tier2Dialog.title")}
      description={t("tier2Dialog.description", { domain })}
      cancelLabel={t("tier2Dialog.cancel")}
      confirmLabel={t("tier2Dialog.confirm")}
      confirmDisabled={!consent || !estimate || starting}
      onConfirm={onConfirm}
    >
      {unverified && (
        <div
          role="alert"
          className="flex gap-3 rounded-md border !border-severity-medium/40 bg-severity-medium/10 px-4 py-3"
        >
          <TriangleAlert className="mt-0.5 size-4 shrink-0 text-severity-medium" aria-hidden />
          <div className="space-y-1">
            <p className="font-medium text-foreground">{t("tier2Dialog.unverifiedTitle")}</p>
            <p className="text-secondary">{t("tier2Dialog.unverified")}</p>
          </div>
        </div>
      )}
      {estimate ? (
        <>
          <section className="space-y-2" aria-labelledby={`${consentId}-methods`}>
            <h3 id={`${consentId}-methods`} className="font-medium">
              {t("tier2Dialog.methods")}
            </h3>
            <ul className="list-inside list-disc space-y-1 text-secondary marker:text-subtle">
              {estimate.methods.map((method) => (
                <li key={method}>
                  {t(`tier2Dialog.method.${method}` as never, {
                    max: number(estimate.max_permutations),
                    defaultValue: method,
                  })}
                </li>
              ))}
            </ul>
          </section>
          <dl className="grid gap-x-6 gap-y-2 rounded-md border bg-background/40 p-4 sm:grid-cols-[auto_1fr]">
            <dt className="text-secondary">{t("tier2Dialog.queries")}</dt>
            <dd className="tabular-nums">
              {t("tier2Dialog.queriesValue", {
                planned: number(estimate.planned_queries),
                max: number(estimate.max_queries),
              })}
            </dd>
            <dt className="text-secondary">{t("tier2Dialog.rate")}</dt>
            <dd className="tabular-nums">
              {t("tier2Dialog.rateValue", { qps: number(estimate.qps) })}
            </dd>
            <dt className="text-secondary">{t("tier2Dialog.duration")}</dt>
            <dd className="tabular-nums">
              {t("tier2Dialog.durationValue", {
                estimate: duration(estimate.estimated_seconds),
                budget: duration(estimate.time_budget_s),
              })}
            </dd>
            <dt className="text-secondary">{t("tier2Dialog.wordlist")}</dt>
            <dd>
              <span className="font-mono text-[13px] break-all">
                {t("tier2Dialog.wordlistValue", {
                  name: estimate.wordlist_name,
                  labels: number(estimate.wordlist_labels),
                })}
              </span>{" "}
              <span className="text-secondary">
                ·{" "}
                {t(`tier2Dialog.wordlistSource.${estimate.wordlist_source}` as never, {
                  defaultValue: estimate.wordlist_source,
                })}
              </span>
            </dd>
          </dl>
          <p className="text-secondary">{t("tier2Dialog.scope", { domain })}</p>
        </>
      ) : (
        <p role="alert" className="text-severity-critical">
          {t("tier2Dialog.unavailable")}
        </p>
      )}
      <div className="flex items-start gap-3 rounded-md border px-4 py-3">
        <input
          id={consentId}
          type="checkbox"
          checked={consent}
          onChange={(event) => setConsent(event.target.checked)}
          className="mt-0.5 size-4 shrink-0 accent-primary"
        />
        <label htmlFor={consentId} className="font-medium">
          {t("tier2Dialog.consent")}
        </label>
      </div>
    </ConfirmDialog>
  );
}
