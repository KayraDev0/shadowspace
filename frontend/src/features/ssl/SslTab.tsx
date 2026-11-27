import { createColumnHelper } from "@tanstack/react-table";
import { Lock } from "lucide-react";
import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link, useSearchParams } from "react-router-dom";

import { investigationPath } from "@/app/nav";

import { Badge } from "@/components/shared/badges";
import { ClassicRetry } from "@/components/shared/ClassicRetry";
import { DataTable } from "@/components/shared/DataTable";
import { FoldedNames, WildcardDefaultBadge } from "@/components/shared/hosts";
import { PartialNotice } from "@/components/shared/PartialNotice";
import { EmptyState, StatCard } from "@/components/shared/layout";
import { MonoValue } from "@/components/shared/MonoValue";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { CertificateCard } from "@/features/ssl/CertificateCard";
import { useCurrentInvestigation } from "@/features/investigations/context";
import type { TlsHost } from "@/lib/api/facts";
import { isTlsProblemHost, tlsState } from "@/lib/phase3";

const column = createColumnHelper<TlsHost>();

/** Hosts without a certificate to show. Neutral on purpose: none of this is an error. */
function WithoutCertificate({ hosts }: { hosts: TlsHost[] }) {
  const { t } = useTranslation();
  const columns = useMemo(
    () => [
      column.accessor("host", {
        header: t("table.host"),
        cell: (info) => <MonoValue value={info.getValue()} />,
      }),
      column.accessor((row) => t(`tlsState.${tlsState(row)}`), {
        id: "state",
        header: t("table.status"),
        cell: (info) => (
          <span className="flex flex-wrap gap-1">
            <Badge>{info.getValue()}</Badge>
            {info.row.original.wildcard_default && <WildcardDefaultBadge />}
          </span>
        ),
      }),
      column.accessor((row) => row.reason ?? "", {
        id: "reason",
        header: t("ssl.technicalDetail"),
        cell: (info) => (
          <span className="space-y-1">
            <span className="block font-mono text-[13px] break-words text-secondary">
              {info.getValue() || "—"}
            </span>
            {info.row.original.classic_retry && <ClassicRetry retry={{}} />}
          </span>
        ),
      }),
    ],
    [t],
  );
  return (
    <section className="space-y-3">
      <div>
        <h2 className="font-medium">{t("ssl.otherTitle", { total: hosts.length })}</h2>
        <p className="text-sm text-secondary">{t("ssl.otherNote")}</p>
      </div>
      <DataTable
        data={hosts}
        columns={columns}
        template="minmax(14rem,2fr) minmax(12rem,1.2fr) minmax(10rem,2fr)"
        label={t("ssl.otherTitle", { total: hosts.length })}
      />
    </section>
  );
}

/** HTTP works here and port 443 offers no TLS: the web rules report it. */
function NotOffered({
  hosts,
  investigationId,
  notUsed,
}: {
  hosts: TlsHost[];
  investigationId: string;
  notUsed: boolean;
}) {
  const { t } = useTranslation();
  return (
    <section className="space-y-3 rounded-lg border bg-surface p-5">
      <div className="space-y-1">
        <h2 className="flex flex-wrap items-center gap-2 font-medium">
          {t("ssl.notOfferedTitle", { total: hosts.length })}
          {notUsed && <Badge>{t("grade.tlsNotUsed")}</Badge>}
        </h2>
        <p className="text-sm text-secondary">{t("ssl.notOfferedNote")}</p>
      </div>
      <FoldedNames names={hosts.map((host) => host.host)} limit={8} />
      <div className="flex flex-wrap gap-2">
        <Button asChild variant="outline" size="sm">
          <Link to={investigationPath(investigationId, "web")}>{t("ssl.seeWeb")}</Link>
        </Button>
        <Button asChild variant="outline" size="sm">
          <Link to={`${investigationPath(investigationId, "findings")}?category=web`}>
            {t("ssl.seeFindings")}
          </Link>
        </Button>
      </div>
    </section>
  );
}

export default function SslTab() {
  const { t } = useTranslation();
  const { investigation, tls } = useCurrentInvestigation();
  const [params, setParams] = useSearchParams();
  const [search, setSearch] = useState("");
  const onlyProblems = params.get("problems") === "1";
  const hosts = useMemo(() => tls.hosts ?? [], [tls.hosts]);

  if (!hosts.length) {
    return (
      <EmptyState
        icon={Lock}
        title={t("ssl.emptyTitle")}
        description={t(tls.hosts ? "ssl.emptyDescription" : "common.notCollected")}
      />
    );
  }

  const examined = hosts.filter((host) => host.status === "ok");
  const problemHosts = examined.filter(isTlsProblemHost);
  const notOffered = hosts.filter((host) => tlsState(host) === "not_offered");
  const others = hosts.filter((host) => host.status !== "ok" && tlsState(host) !== "not_offered");
  const notUsed = investigation.grades.some(
    (grade) => grade.category === "tls" && grade.reason === "tls_not_used",
  );
  const needle = search.trim().toLowerCase();
  const matches = (host: TlsHost) => !needle || host.host.includes(needle);
  const cards = (onlyProblems ? problemHosts : examined).filter(matches);

  const setOnlyProblems = (value: boolean) => {
    const next = new URLSearchParams(params);
    if (value) next.set("problems", "1");
    else next.delete("problems");
    setParams(next, { replace: true });
  };

  return (
    <div className="space-y-6">
      <PartialNotice collectors={investigation.collectors} name="tls" />
      <div className="space-y-2">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <StatCard label={t("ssl.examined")} value={examined.length} />
          <StatCard
            label={t("ssl.withProblems")}
            // Without a single certificate there is nothing to call problem free.
            value={examined.length ? problemHosts.length : "—"}
          />
          <StatCard label={t("ssl.notOfferedCount")} value={notOffered.length} />
          <StatCard label={t("ssl.unseenCount")} value={others.length} />
        </div>
        {/* Problem certificates are part of the examined ones, so they are not added. */}
        <p className="text-sm text-secondary tabular-nums">
          {t("ssl.breakdown", {
            total: hosts.length,
            examined: examined.length,
            notOffered: notOffered.length,
            unseen: others.length,
          })}
        </p>
      </div>
      {notOffered.length > 0 && !onlyProblems && (
        <NotOffered hosts={notOffered} investigationId={investigation.id} notUsed={notUsed} />
      )}
      {examined.length === 0 && !notUsed && (
        <p className="rounded-lg border bg-surface px-4 py-3 text-sm text-secondary">
          {t("ssl.noneExamined")}
        </p>
      )}
      {examined.length > 0 && (
        <section className="space-y-3">
          <div className="flex flex-wrap items-center gap-4">
            <Input
              type="search"
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              placeholder={t("common.search")}
              aria-label={t("common.search")}
              className="max-w-xs"
            />
            <label className="flex cursor-pointer items-center gap-2 text-sm">
              <input
                type="checkbox"
                role="switch"
                checked={onlyProblems}
                onChange={(event) => setOnlyProblems(event.target.checked)}
                className="size-4 accent-primary focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
              />
              {t("ssl.onlyProblems")}
            </label>
            <span className="ml-auto text-sm text-secondary tabular-nums" aria-live="polite">
              {t("ssl.shown", { count: cards.length, total: examined.length })}
            </span>
          </div>
          {cards.length === 0 ? (
            <EmptyState
              icon={Lock}
              title={t(
                onlyProblems && !problemHosts.length ? "ssl.noProblemHosts" : "common.noResults",
              )}
            />
          ) : (
            <div className="grid grid-cols-1 items-start gap-4 xl:grid-cols-2">
              {cards.map((host) => (
                <CertificateCard key={host.host} host={host} trustStore={tls.trust_store} />
              ))}
            </div>
          )}
        </section>
      )}
      {!onlyProblems && others.length > 0 && <WithoutCertificate hosts={others} />}
    </div>
  );
}
