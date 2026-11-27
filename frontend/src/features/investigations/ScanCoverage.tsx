import { useTranslation } from "react-i18next";

import { Badge } from "@/components/shared/badges";
import { Card, CardTitle } from "@/components/ui/card";
import { useLanguage } from "@/i18n";
import type { TargetsFacts, WildcardProbeFacts } from "@/lib/api/facts";
import type { CollectorState } from "@/lib/api/types";
import { formatNumber } from "@/lib/format";
import { PROBE_VERDICTS, scanLimits, shortPattern } from "@/lib/phase3";

/** What was contacted, what was left out and which results are only partial. */
export function ScanCoverage({
  apex,
  targets,
  wildcard,
  collectors,
}: {
  apex: string;
  targets: TargetsFacts;
  wildcard: WildcardProbeFacts;
  collectors: CollectorState[];
}) {
  const { t } = useTranslation();
  const language = useLanguage();
  const number = (value: number) => formatNumber(value, language);
  const { dropped, partial } = scanLimits(collectors);
  const counts = targets.counts;
  if (!counts && !dropped && !partial.length) return null;
  const skipped = (["over_limit", "wildcard_skipped", "non_public"] as const).filter(
    (key) => counts?.[key],
  );
  const verdicts = PROBE_VERDICTS.filter((verdict) => wildcard.counts?.[verdict]);
  return (
    <Card className="space-y-4 text-sm">
      <CardTitle>{t("coverage.title")}</CardTitle>
      {counts && (
        <div className="space-y-2">
          <p>
            {t("coverage.selected", {
              selected: number(counts.selected ?? 0),
              eligible: number(counts.eligible ?? 0),
            })}
          </p>
          {skipped.length > 0 && (
            <ul className="flex flex-wrap gap-1.5">
              {skipped.map((key) => (
                <li key={key}>
                  <Badge>
                    {t(`contact.${key}`)}: {number(counts[key] ?? 0)}
                  </Badge>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
      {!!targets.patterns?.length && (
        <div className="space-y-2">
          <p className="text-secondary">{t("coverage.patterns")}</p>
          <ul className="flex flex-wrap gap-1.5">
            {targets.patterns.map((item) => (
              <li key={item.pattern}>
                <Badge className="font-mono">
                  {shortPattern(item.pattern, apex)}: {number(item.selected)}/{number(item.total)}
                </Badge>
              </li>
            ))}
          </ul>
        </div>
      )}
      {verdicts.length > 0 && (
        <div className="space-y-2">
          <p className="text-secondary">{t("coverage.wildcard")}</p>
          <ul className="flex flex-wrap gap-1.5">
            {verdicts.map((verdict) => (
              <li key={verdict}>
                <Badge>
                  {t(`probeVerdict.${verdict}`)}: {number(wildcard.counts?.[verdict] ?? 0)}
                </Badge>
              </li>
            ))}
          </ul>
        </div>
      )}
      {dropped > 0 && (
        <p className="text-severity-medium">{t("coverage.dropped", { total: number(dropped) })}</p>
      )}
      {partial.length > 0 && (
        <ul className="space-y-1 text-severity-medium">
          {partial.map((item) => (
            <li key={item.collector}>
              {t("coverage.partial", {
                collector: t(`collectors.${item.collector}` as never),
                checked: number(item.checked),
                total: number(item.total),
              })}
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}
