import { useTranslation } from "react-i18next";

import { useLanguage } from "@/i18n";
import type { ChangedLimit } from "@/lib/api/types";
import { formatNumber } from "@/lib/format";

export function LimitChanges({ changed }: { changed: ChangedLimit[] }) {
  const { t } = useTranslation();
  const language = useLanguage();
  const number = (value: number) => formatNumber(value, language);
  return (
    <div className="space-y-3">
      <ul className="space-y-2 rounded-md border bg-background p-3">
        {changed.map((item) => (
          <li key={item.setting}>
            <span className="font-mono text-[13px] break-all">{item.setting}</span>
            <span className="block text-secondary">
              {t("rescan.values", { used: number(item.used), current: number(item.current) })}
            </span>
            {item.setting === "HTTP_HOST_LIMIT" && item.current > item.used && (
              <span className="mt-1 block text-severity-medium">
                {t("rescan.moreHosts", { current: number(item.current) })}
              </span>
            )}
          </li>
        ))}
      </ul>
      <p className="text-secondary">
        {t("rescan.sameSettings")}{" "}
        <code className="mt-1 block rounded-md border bg-background p-2 font-mono text-[13px] break-words text-foreground">
          {changed.map((item) => `${item.setting}=${item.used}`).join(" ")} make dev
        </code>
      </p>
    </div>
  );
}
