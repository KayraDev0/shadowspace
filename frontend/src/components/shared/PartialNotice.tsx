import { TriangleAlert } from "lucide-react";
import { useTranslation } from "react-i18next";

import { useLanguage } from "@/i18n";
import type { CollectorState } from "@/lib/api/types";
import { formatNumber } from "@/lib/format";
import { scanLimits } from "@/lib/phase3";

/** Said on the page itself when a time limit cut its collector short. */
export function PartialNotice({
  collectors,
  name,
}: {
  collectors: CollectorState[];
  name: string;
}) {
  const { t } = useTranslation();
  const language = useLanguage();
  const item = scanLimits(collectors).partial.find((entry) => entry.collector === name);
  if (!item) return null;
  return (
    <p className="flex gap-2 rounded-lg border bg-surface px-4 py-3 text-sm text-severity-medium">
      <TriangleAlert className="mt-0.5 size-4 shrink-0" aria-hidden />
      {t("coverage.partial", {
        collector: t(`collectors.${name}` as never),
        checked: formatNumber(item.checked, language),
        total: formatNumber(item.total, language),
      })}
    </p>
  );
}
