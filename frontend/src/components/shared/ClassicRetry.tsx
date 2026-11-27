import { useTranslation } from "react-i18next";

import type { KeyExchangeRetry } from "@/lib/api/facts";

/** Says that a result comes from the second, smaller offer, and what was agreed on. */
export function ClassicRetry({ retry }: { retry: KeyExchangeRetry }) {
  const { t } = useTranslation();
  const details = [
    retry.group && t("classicRetry.group", { value: retry.group }),
    !retry.group && retry.offered_group
      ? t("classicRetry.offered", { value: retry.offered_group })
      : null,
    retry.protocol,
    retry.cipher,
  ].filter(Boolean);
  return (
    <span className="block text-xs text-secondary">
      {t("classicRetry.note")}
      {details.length > 0 && (
        <span className="block font-mono break-all">{details.join(" · ")}</span>
      )}
    </span>
  );
}
