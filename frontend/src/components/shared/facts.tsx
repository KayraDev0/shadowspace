import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";

import { MonoValue } from "@/components/shared/MonoValue";
import { Badge } from "@/components/shared/badges";
import type { Tri } from "@/lib/api/facts";

/** A label/value list for technical facts. */
export function FactList({ items }: { items: [label: string, value: ReactNode][] }) {
  return (
    <dl className="divide-y divide-border">
      {items.map(([label, value]) => (
        <div key={label} className="grid gap-1 py-2.5 text-sm sm:grid-cols-[11rem_1fr] sm:gap-4">
          <dt className="text-secondary">{label}</dt>
          <dd className="min-w-0">{value}</dd>
        </div>
      ))}
    </dl>
  );
}

export function MonoList({ values }: { values: string[] | undefined }) {
  if (!values?.length) return <span className="text-subtle">—</span>;
  return (
    <ul className="space-y-1">
      {values.map((value, index) => (
        <li key={`${index}:${value}`}>
          <MonoValue value={value} />
        </li>
      ))}
    </ul>
  );
}

export function OptionalMono({ value }: { value: string | null | undefined }) {
  return value ? <MonoValue value={value} /> : <span className="text-subtle">—</span>;
}

/** Three states: "unknown" must never look like "absent". */
export function TriBadge({ value, yes, no }: { value: Tri; yes?: string; no?: string }) {
  const { t } = useTranslation();
  if (value === null || value === undefined) {
    return <Badge className="border border-dashed bg-transparent">{t("common.unknown")}</Badge>;
  }
  return value ? (
    <Badge className="bg-emerald-500/12 text-emerald-400">{yes ?? t("common.present")}</Badge>
  ) : (
    <Badge>{no ?? t("common.absent")}</Badge>
  );
}
