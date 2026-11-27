import { Asterisk } from "lucide-react";
import { useTranslation } from "react-i18next";

import type { SubdomainFacts } from "@/lib/api/facts";

/** Explains why names are marked as wildcard answers, or that this could not be checked. */
export function WildcardNotice({ wildcard }: { wildcard: SubdomainFacts["wildcard"] }) {
  const { t } = useTranslation();
  if (!wildcard || wildcard.enabled === false) return null;
  return (
    <div className="flex gap-3 rounded-lg border bg-surface px-4 py-3 text-sm">
      <Asterisk className="mt-0.5 size-4 shrink-0 text-secondary" aria-hidden />
      <div className="min-w-0 space-y-1">
        <p>{t(wildcard.enabled ? "subdomains.wildcardOn" : "subdomains.wildcardUnknown")}</p>
        {wildcard.zones?.map((zone) => (
          <p key={zone.zone} className="font-mono text-[13px] break-all text-secondary">
            *.{zone.zone} →{" "}
            {[...(zone.cname ?? []), ...(zone.a ?? []), ...(zone.aaaa ?? [])].join(", ")}
          </p>
        ))}
      </div>
    </div>
  );
}
