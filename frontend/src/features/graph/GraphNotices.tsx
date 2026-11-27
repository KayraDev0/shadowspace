import { History, Info, Layers } from "lucide-react";
import { useTranslation } from "react-i18next";

import { Button } from "@/components/ui/button";
import { useLanguage } from "@/i18n";
import type { Graph } from "@/lib/api/types";
import { formatNumber } from "@/lib/format";

import { expansions, type CrowdedAddress } from "./model";

function Note({ icon: Icon, children }: { icon: typeof Info; children: React.ReactNode }) {
  return (
    <div className="flex items-start gap-2 rounded-md border bg-surface px-3 py-2 text-sm text-secondary">
      <Icon className="mt-0.5 size-4 shrink-0 text-subtle" aria-hidden />
      <div className="flex min-w-0 flex-1 flex-wrap items-center gap-x-3 gap-y-1">{children}</div>
    </div>
  );
}

/** What the server did to keep the graph readable, and how the findings were placed. */
export function GraphNotices({
  graph,
  expand,
  archive,
  onShowArchive,
  onCollapse,
  filteredOut,
  crowded,
  onGroupIp,
}: {
  graph: Graph;
  expand: readonly string[];
  archive: boolean;
  onShowArchive: () => void;
  onCollapse: (key: string) => void;
  filteredOut: number;
  /** Addresses with many names; empty once grouping by address is on. */
  crowded: readonly CrowdedAddress[];
  onGroupIp: () => void;
}) {
  const { t } = useTranslation();
  const language = useLanguage();
  const number = (value: number) => formatNumber(value, language);
  const { stats, grouping } = graph;
  const legacy = graph.finding_links === "matched" || graph.finding_links === "mixed";
  const opened = expansions(graph, expand);
  const hiddenArchive = stats.hidden.low_confidence;

  return (
    <div className="space-y-2" aria-live="polite">
      {legacy && (
        <Note icon={History}>
          <span className="text-foreground">{t("graph.notice.legacy")}</span>
        </Note>
      )}
      {grouping.auto_large && (
        <Note icon={Layers}>{t("graph.notice.autoLarge", { total: number(stats.assets) })}</Note>
      )}
      {grouping.limited && <Note icon={Layers}>{t("graph.notice.limited")}</Note>}
      {crowded[0] && (
        <Note icon={Layers}>
          <span>
            {t("graph.notice.crowded", {
              address: crowded[0].label,
              total: number(crowded[0].hosts),
            })}
          </span>
          <Button variant="ghost" size="sm" onClick={onGroupIp}>
            {t("graph.groupIp")}
          </Button>
        </Note>
      )}
      {(grouping.risky_kept ?? 0) > 0 && (
        <Note icon={Info}>
          {t("graph.notice.riskyKept", { total: number(grouping.risky_kept ?? 0) })}
        </Note>
      )}
      {opened.map((item) => (
        <Note key={item.key} icon={Layers}>
          <span>
            {t("graph.notice.expanded", {
              label: item.label,
              shown: number(item.shown),
              total: number(item.total),
            })}
          </span>
          <Button variant="ghost" size="sm" onClick={() => onCollapse(item.key)}>
            {t("graph.notice.collapse")}
          </Button>
        </Note>
      ))}
      {(hiddenArchive > 0 && !archive) || filteredOut > 0 ? (
        <Note icon={Info}>
          {hiddenArchive > 0 && !archive && (
            <>
              <span>{t("graph.notice.hiddenArchive", { total: number(hiddenArchive) })}</span>
              <Button variant="ghost" size="sm" onClick={onShowArchive}>
                {t("graph.showArchive")}
              </Button>
            </>
          )}
          {filteredOut > 0 && <span>{t("graph.filteredOut", { total: number(filteredOut) })}</span>}
        </Note>
      ) : null}
    </div>
  );
}
