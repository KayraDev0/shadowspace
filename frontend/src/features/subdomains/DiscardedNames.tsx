import { createColumnHelper } from "@tanstack/react-table";
import { ChevronRight } from "lucide-react";
import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";

import { DataTable } from "@/components/shared/DataTable";
import { MonoValue } from "@/components/shared/MonoValue";
import { noiseKey, type DiscardedName } from "@/lib/subdomains";

const column = createColumnHelper<DiscardedName>();

/** Collapsed list of the names dropped as noise, so that nothing disappears silently. */
export function DiscardedNames({ names }: { names: DiscardedName[] }) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const columns = useMemo(
    () => [
      column.accessor("name", {
        header: t("subdomains.discardedName"),
        cell: (info) => <MonoValue value={info.getValue()} />,
      }),
      column.accessor((row) => t(noiseKey(row), { name: row.related }), {
        id: "reason",
        header: t("subdomains.reason"),
        cell: (info) => <span className="break-words text-secondary">{info.getValue()}</span>,
      }),
    ],
    [t],
  );

  return (
    <details
      className="group rounded-lg border bg-surface"
      onToggle={(event) => setOpen(event.currentTarget.open)}
    >
      <summary className="flex cursor-pointer list-none items-center gap-2 rounded-lg px-4 py-3 text-sm font-medium focus-visible:outline-2 focus-visible:outline-ring">
        <ChevronRight className="size-4 text-secondary group-open:rotate-90" aria-hidden />
        {t("subdomains.discardedTitle", { total: names.length })}
      </summary>
      {/* Rendered only when open: the list can hold thousands of names. */}
      {open && (
        <div className="space-y-3 border-t p-4">
          <p className="text-sm text-secondary">{t("subdomains.discardedNote")}</p>
          <DataTable
            data={names}
            columns={columns}
            template="minmax(14rem,1.4fr) minmax(16rem,1fr)"
            label={t("subdomains.discardedTitle", { total: names.length })}
          />
        </div>
      )}
    </details>
  );
}
