import { Cpu, TriangleAlert } from "lucide-react";
import { memo } from "react";
import { useTranslation } from "react-i18next";

import { Badge } from "@/components/shared/badges";
import { FoldedNames } from "@/components/shared/hosts";
import { InternetDbNotice } from "@/components/shared/InternetDbNotice";
import { EmptyState } from "@/components/shared/layout";
import { MonoValue } from "@/components/shared/MonoValue";
import { useCurrentInvestigation } from "@/features/investigations/context";
import type { InternetDbFacts, Technology } from "@/lib/api/facts";
import { groupTechnologies, techCategory } from "@/lib/phase3";
import { SEVERITY_BADGE, SEVERITY_COLOR } from "@/lib/severity";

/** Entries shown per list before folding the rest. */
const LIMIT = 6;

/** InternetDB tags an address, so it cannot say which of its products is unsupported. */
function EndOfLife({ eol }: { eol: NonNullable<InternetDbFacts["eol"]> }) {
  const { t } = useTranslation();
  return (
    <section
      className="space-y-3 rounded-lg border border-l-2 bg-surface p-5"
      style={{ borderLeftColor: SEVERITY_COLOR.medium }}
    >
      <h2 className="flex flex-wrap items-center gap-2 font-medium">
        <TriangleAlert className="size-4 text-severity-medium" aria-hidden />
        {t("techTab.eolTitle")}
        <Badge className={SEVERITY_BADGE.medium}>{t("severity.medium")}</Badge>
      </h2>
      <p className="text-sm text-secondary">{t("techTab.eolNote")}</p>
      <ul className="space-y-3 text-sm">
        {eol.names?.map((entry) => (
          <li key={entry.ip} className="space-y-1">
            <MonoValue value={entry.ip} />
            <p className="font-mono text-[13px] break-all text-secondary">
              {entry.cpes.join(", ") || "—"}
            </p>
            <FoldedNames names={entry.hosts} total={entry.host_count} limit={3} />
          </li>
        ))}
      </ul>
    </section>
  );
}

function Occurrences<Entry>({
  title,
  note,
  entries,
  render,
}: {
  title: string;
  note?: string;
  entries: Entry[];
  render: (entry: Entry) => React.ReactNode;
}) {
  const { t } = useTranslation();
  const rows = (list: Entry[]) => list.map((entry, index) => <li key={index}>{render(entry)}</li>);
  return (
    <div className="space-y-2">
      <h4 className="text-xs font-medium text-subtle uppercase">
        {title} ({entries.length})
      </h4>
      {note && <p className="text-xs text-subtle">{note}</p>}
      <ul className="space-y-2">{rows(entries.slice(0, LIMIT))}</ul>
      {entries.length > LIMIT && (
        <details>
          <summary className="w-fit cursor-pointer rounded text-xs text-secondary hover:text-foreground focus-visible:outline-2 focus-visible:outline-ring">
            {t("common.showMore", { total: entries.length - LIMIT })}
          </summary>
          <ul className="mt-2 max-h-72 space-y-2 overflow-y-auto" tabIndex={0}>
            {rows(entries.slice(LIMIT))}
          </ul>
        </details>
      )}
    </div>
  );
}

const TechnologyCard = memo(function TechnologyCard({ item }: { item: Technology }) {
  const { t } = useTranslation();
  const versions = [
    ...new Set([...item.hosts, ...item.addresses].flatMap((entry) => entry.version ?? [])),
  ].sort();
  const version = (value: string | null) => (
    <Badge className={value ? "font-mono" : undefined}>{value ?? t("techTab.noVersion")}</Badge>
  );
  return (
    <article className="space-y-4 rounded-lg border bg-surface p-5">
      <header className="space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="font-medium break-words">{item.name}</h3>
          <span className="flex gap-1">
            {item.sources.map((source) => (
              <Badge key={source} className="border bg-transparent">
                {t(`techSource.${source}`)}
              </Badge>
            ))}
          </span>
        </div>
        <p className="text-sm text-secondary">
          {t("techTab.versions")}:{" "}
          <span className="font-mono text-[13px] break-all">
            {versions.length ? versions.join(", ") : t("techTab.noVersion")}
          </span>
        </p>
      </header>
      {item.hosts.length > 0 && (
        <Occurrences
          title={t("techTab.onHosts")}
          entries={item.hosts}
          render={(entry) => (
            <div className="space-y-0.5">
              <p className="flex flex-wrap items-center gap-1.5">
                <MonoValue value={entry.host} />
                {version(entry.version)}
              </p>
              <p className="font-mono text-xs break-all text-subtle">{entry.evidence}</p>
            </div>
          )}
        />
      )}
      {item.addresses.length > 0 && (
        <Occurrences
          title={t("techTab.onAddresses")}
          note={t("techTab.addressNote")}
          entries={item.addresses}
          render={(entry) => (
            <div className="space-y-0.5">
              <p className="flex flex-wrap items-center gap-1.5">
                <MonoValue value={entry.ip} />
                {version(entry.version)}
              </p>
              <p className="font-mono text-xs break-all text-subtle">{entry.cpe}</p>
              <p className="text-xs break-all text-subtle">
                {t("techTab.resolvingHosts", { total: entry.host_count })}:{" "}
                {entry.hosts.slice(0, 3).join(", ")}
                {entry.host_count > 3 && " …"}
              </p>
            </div>
          )}
        />
      )}
    </article>
  );
});

export default function TechnologiesTab() {
  const { t } = useTranslation();
  const { tech, internetdb } = useCurrentInvestigation();
  const technologies = tech.technologies ?? [];
  const eol = internetdb.eol?.names?.length ? internetdb.eol : undefined;

  if (!technologies.length && !eol) {
    return (
      <EmptyState
        icon={Cpu}
        title={t("techTab.emptyTitle")}
        description={t(
          !tech.technologies
            ? "common.notCollected"
            : tech.checked
              ? "techTab.emptyDescription"
              : "techTab.notEvaluated",
        )}
      />
    );
  }

  return (
    <div className="space-y-6">
      <InternetDbNotice facts={internetdb} />
      {eol && <EndOfLife eol={eol} />}
      <p className="text-sm text-secondary">{t("techTab.coverageNote")}</p>
      {groupTechnologies(technologies).map(([category, items]) => (
        <section key={category} className="space-y-3">
          <h2 className="font-medium">
            {t(`techCategory.${techCategory(category)}`)}{" "}
            <span className="text-subtle tabular-nums">{items.length}</span>
          </h2>
          <div className="grid grid-cols-1 items-start gap-4 md:grid-cols-2 2xl:grid-cols-3">
            {items.map((item) => (
              <TechnologyCard key={item.name} item={item} />
            ))}
          </div>
        </section>
      ))}
    </div>
  );
}
