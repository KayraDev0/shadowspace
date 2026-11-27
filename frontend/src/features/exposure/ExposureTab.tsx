import { Server } from "lucide-react";
import { memo, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";

import { Badge } from "@/components/shared/badges";
import { FactList, OptionalMono } from "@/components/shared/facts";
import { FoldedNames } from "@/components/shared/hosts";
import { InternetDbNotice } from "@/components/shared/InternetDbNotice";
import { EmptyState, StatCard } from "@/components/shared/layout";
import { MonoValue } from "@/components/shared/MonoValue";
import { Input } from "@/components/ui/input";
import { CveList } from "@/features/exposure/CveList";
import { useCurrentInvestigation } from "@/features/investigations/context";
import { useSubdomains } from "@/lib/api/hooks";
import {
  addressesOfNames,
  exposureAddresses,
  RISKY_PORTS,
  type ExposureAddress,
} from "@/lib/phase3";
import { SEVERITY_BADGE } from "@/lib/severity";

/** Registry names often end with the country code already. */
function organization({ organization: name, country }: NonNullable<ExposureAddress["asn"]>) {
  const repeated = country && name?.endsWith(`, ${country}`);
  return [name, repeated ? null : country].filter(Boolean).join(" · ");
}

const AddressCard = memo(function AddressCard({ item }: { item: ExposureAddress }) {
  const { t } = useTranslation();
  const { asn, internetdb } = item;
  const ipv6 = item.ip.includes(":");
  const provider = asn?.provider_kind;
  return (
    <article
      className="space-y-4 rounded-lg border bg-surface p-5"
      style={{ contentVisibility: "auto", containIntrinsicSize: "auto 22rem" }}
      aria-label={item.ip}
    >
      <header className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="font-medium">
          <MonoValue value={item.ip} />
        </h3>
        <span className="flex flex-wrap gap-1.5">
          {provider && (
            <Badge className="border bg-transparent text-foreground">
              {t(`providerKind.${provider}`)}
              {asn.provider && ` · ${asn.provider}`}
            </Badge>
          )}
          {internetdb?.tags?.map((tag) => (
            <Badge key={tag}>{tag}</Badge>
          ))}
        </span>
      </header>
      <FactList
        items={[
          [
            "ASN",
            asn ? (
              <span key="asn" className="flex flex-wrap items-center gap-x-2">
                <MonoValue value={`AS${asn.asn}`} />
                <span className="text-secondary">{organization(asn)}</span>
              </span>
            ) : (
              <span key="asn" className="text-secondary">
                {t("exposure.asnUnknown")}
              </span>
            ),
          ],
          [t("exposure.prefix"), <OptionalMono key="prefix" value={asn?.prefix} />],
          [
            t("exposure.ports"),
            !internetdb ? (
              <Badge key="ports">{t(ipv6 ? "exposure.ipv6" : "exposure.notQueried")}</Badge>
            ) : internetdb.status === "failed" ? (
              <span key="ports" className="space-y-1">
                <Badge className="border border-dashed bg-transparent">
                  {t("exposure.notQueried")}
                </Badge>
                <span className="block text-xs text-secondary">
                  {t(`internetDbError.${internetdb.error ?? "unreachable"}`)}
                </span>
              </span>
            ) : !internetdb.found ? (
              <Badge key="ports">{t("exposure.noRecord")}</Badge>
            ) : internetdb.ports?.length ? (
              <ul key="ports" className="flex flex-wrap gap-1.5">
                {internetdb.ports.map((port) => {
                  const service = RISKY_PORTS[port];
                  return (
                    <li key={port}>
                      <Badge className={service ? SEVERITY_BADGE.high : "font-mono"}>
                        {port}
                        {service && ` · ${service} · ${t("severity.high")}`}
                      </Badge>
                    </li>
                  );
                })}
              </ul>
            ) : (
              <span key="ports" className="text-secondary">
                {t("exposure.noPorts")}
              </span>
            ),
          ],
          [
            t("exposure.hosts", { total: item.host_count }),
            <FoldedNames key="hosts" names={item.hosts} total={item.host_count} />,
          ],
        ]}
      />
      {internetdb?.cves?.length ? (
        <CveList cves={internetdb.cves} total={internetdb.cve_count} />
      ) : null}
    </article>
  );
});

export default function ExposureTab() {
  const { t } = useTranslation();
  const { investigation, asn, internetdb } = useCurrentInvestigation();
  const assets = useSubdomains(investigation.id);
  const [search, setSearch] = useState("");
  const addresses = useMemo(
    () => exposureAddresses(asn, internetdb, addressesOfNames(assets.data ?? [])),
    [asn, internetdb, assets.data],
  );

  if (!addresses.length) {
    return (
      <EmptyState
        icon={Server}
        title={t("exposure.emptyTitle")}
        description={t(
          asn.addresses || internetdb.addresses
            ? "exposure.emptyDescription"
            : "common.notCollected",
        )}
      />
    );
  }

  const needle = search.trim().toLowerCase();
  const visible = addresses.filter(
    (item) =>
      !needle ||
      [
        item.ip,
        item.asn?.organization ?? "",
        item.asn?.provider ?? "",
        ...item.hosts,
        ...(item.internetdb?.ports?.map(String) ?? []),
      ].some((value) => value.toLowerCase().includes(needle)),
  );
  const known = addresses.filter((item) => item.internetdb?.found);
  const answered = addresses.some((item) => item.internetdb && item.internetdb.status !== "failed");

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <StatCard label={t("exposure.addresses")} value={addresses.length} />
        <StatCard
          label={t("exposure.withRecord")}
          // Nothing answered: "0 of 3" would read as three addresses without a record.
          value={answered ? `${known.length} / ${addresses.length}` : "—"}
        />
        <StatCard
          label={t("exposure.withCves")}
          // No InternetDB data at all: zero would read as "none".
          value={known.length ? known.filter((item) => item.internetdb?.cve_count).length : "—"}
        />
      </div>
      <InternetDbNotice facts={internetdb} />
      <p className="text-sm text-secondary">{t("exposure.sourceNote")}</p>
      <Input
        type="search"
        value={search}
        onChange={(event) => setSearch(event.target.value)}
        placeholder={t("exposure.search")}
        aria-label={t("exposure.search")}
        className="max-w-xs"
      />
      {visible.length === 0 ? (
        <p className="py-8 text-center text-sm text-secondary">{t("common.noResults")}</p>
      ) : (
        <div className="grid grid-cols-1 items-start gap-4 xl:grid-cols-2">
          {visible.map((item) => (
            <AddressCard key={item.ip} item={item} />
          ))}
        </div>
      )}
    </div>
  );
}
