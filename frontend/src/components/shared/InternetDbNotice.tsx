import { TriangleAlert } from "lucide-react";
import { useTranslation } from "react-i18next";

import type { InternetDbFacts } from "@/lib/api/facts";
import { internetDbFailure } from "@/lib/phase3";

/** Says why there is no port or CVE data, so that it is not read as "nothing found". */
export function InternetDbNotice({ facts }: { facts: InternetDbFacts }) {
  const { t } = useTranslation();
  const failure = internetDbFailure(facts);
  if (!failure) return null;
  return (
    <p className="flex gap-2 rounded-lg border bg-surface px-4 py-3 text-sm text-severity-medium">
      <TriangleAlert className="mt-0.5 size-4 shrink-0" aria-hidden />
      <span>
        {t(`internetDbError.${failure.reason}`)}{" "}
        {t("exposure.failedCount", { failed: failure.failed, total: failure.total })}
      </span>
    </p>
  );
}
