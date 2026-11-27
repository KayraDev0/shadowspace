import { useTranslation } from "react-i18next";

import { Badge } from "@/components/shared/badges";
import { MonoValue } from "@/components/shared/MonoValue";
import { cn } from "@/lib/utils";

/** Marks a host that only repeats its wildcard's default answer: listed, never a finding. */
export function WildcardDefaultBadge() {
  const { t } = useTranslation();
  return (
    <Badge className="border border-dashed bg-transparent">
      <span title={t("hostState.wildcardDefaultHint")}>{t("hostState.wildcardDefault")}</span>
    </Badge>
  );
}

/** A list of names that shows the first few and folds the rest away. */
export function FoldedNames({
  names,
  total = names.length,
  limit = 5,
  className,
}: {
  names: string[];
  /** The real number when `names` was cut short by the backend. */
  total?: number;
  limit?: number;
  className?: string;
}) {
  const { t } = useTranslation();
  const item = (name: string, index: number) => (
    <li key={`${index}:${name}`}>
      <MonoValue value={name} />
    </li>
  );
  const rest = names.slice(limit);
  const unlisted = total - names.length;
  return (
    <div className={cn("space-y-1", className)}>
      <ul className="space-y-1">{names.slice(0, limit).map(item)}</ul>
      {rest.length > 0 && (
        <details>
          <summary className="w-fit cursor-pointer rounded text-xs text-secondary hover:text-foreground focus-visible:outline-2 focus-visible:outline-ring">
            {t("common.showMore", { total: rest.length })}
          </summary>
          <ul className="mt-1 max-h-64 space-y-1 overflow-y-auto" tabIndex={0}>
            {rest.map(item)}
          </ul>
        </details>
      )}
      {unlisted > 0 && (
        <p className="text-xs text-subtle">{t("common.notListed", { total: unlisted })}</p>
      )}
    </div>
  );
}
