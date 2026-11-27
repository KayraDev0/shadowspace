import { ChevronDown, ExternalLink } from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";

import { useLanguage } from "@/i18n";
import { formatNumber } from "@/lib/format";
import { nvdUrl } from "@/lib/phase3";

/** Collapsed by default: one address can have hundreds of entries. */
export function CveList({ cves, total = cves.length }: { cves: string[]; total?: number }) {
  const { t } = useTranslation();
  const language = useLanguage();
  const [open, setOpen] = useState(false);
  return (
    <details className="group" onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary className="flex w-fit cursor-pointer list-none items-start gap-1 rounded text-sm text-severity-medium focus-visible:outline-2 focus-visible:outline-ring">
        <ChevronDown
          className="mt-0.5 size-4 shrink-0 transition-transform group-open:rotate-180 motion-reduce:transition-none"
          aria-hidden
        />
        {t("exposure.cveSummary", { total: formatNumber(total, language) })}
      </summary>
      {/* The links are only put in the page once asked for. */}
      {open && (
        <div className="mt-2 space-y-2">
          <ul
            className="grid max-h-64 grid-cols-[repeat(auto-fill,minmax(10.5rem,1fr))] gap-1 overflow-y-auto rounded-md border bg-background p-3"
            tabIndex={0}
          >
            {cves.map((cve) => {
              const url = nvdUrl(cve);
              return (
                <li key={cve} className="font-mono text-[13px]">
                  {url ? (
                    <a
                      href={url}
                      target="_blank"
                      rel="noreferrer noopener"
                      className="inline-flex items-center gap-1 rounded text-primary hover:underline focus-visible:outline-2 focus-visible:outline-ring"
                    >
                      {cve}
                      <ExternalLink className="size-3" aria-hidden />
                    </a>
                  ) : (
                    cve
                  )}
                </li>
              );
            })}
          </ul>
          {total > cves.length && (
            <p className="text-xs text-subtle">
              {t("exposure.cvesNotListed", { total: total - cves.length })}
            </p>
          )}
        </div>
      )}
    </details>
  );
}
