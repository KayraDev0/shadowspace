import { createColumnHelper } from "@tanstack/react-table";
import { Network } from "lucide-react";
import { useMemo } from "react";
import { useTranslation } from "react-i18next";

import { DataTable } from "@/components/shared/DataTable";
import { MonoList, TriBadge } from "@/components/shared/facts";
import { EmptyState } from "@/components/shared/layout";
import { MonoValue } from "@/components/shared/MonoValue";
import { Card, CardTitle } from "@/components/ui/card";
import { useCurrentInvestigation } from "@/features/investigations/context";

interface RecordRow {
  type: string;
  name: string;
  value: string;
  ttl: number | null;
}

const column = createColumnHelper<RecordRow>();

export default function DnsTab() {
  const { t } = useTranslation();
  const { dns } = useCurrentInvestigation();

  const rows = useMemo<RecordRow[]>(() => {
    const sets = Object.entries(dns.records ?? {}).flatMap(([type, set]) =>
      set.values.map((value) => ({ type, name: set.name, value, ttl: set.ttl })),
    );
    const caa = (dns.caa?.records ?? []).map((value) => ({
      type: "CAA",
      name: dns.caa?.found_at ?? "",
      value,
      ttl: null,
    }));
    return [...sets, ...caa];
  }, [dns]);

  const columns = useMemo(
    () => [
      column.accessor("type", {
        header: t("table.type"),
        cell: (info) => <span className="font-mono text-[13px]">{info.getValue()}</span>,
      }),
      column.accessor("name", {
        header: t("table.name"),
        cell: (info) => (
          <span className="font-mono text-[13px] break-all text-secondary">{info.getValue()}</span>
        ),
      }),
      column.accessor("value", {
        header: t("table.value"),
        cell: (info) => <MonoValue value={info.getValue()} />,
      }),
      column.accessor("ttl", {
        header: t("table.ttl"),
        cell: (info) => (
          <span className="font-mono text-[13px] text-subtle">{info.getValue() ?? "—"}</span>
        ),
      }),
    ],
    [t],
  );

  if (!dns.records) return <EmptyState icon={Network} title={t("dnsTab.unavailable")} />;
  if (dns.exists === false) return <EmptyState icon={Network} title={t("dnsTab.notExist")} />;

  return (
    <div className="space-y-4">
      <div className="grid items-start gap-4 lg:grid-cols-2">
        <Card className="space-y-3">
          <div className="flex items-center justify-between">
            <CardTitle>{t("dnsTab.dnssec")}</CardTitle>
            <TriBadge value={dns.dnssec?.enabled} />
          </div>
          <p className="text-sm text-secondary">{t("dnsTab.dnssecNote")}</p>
          <div className="flex gap-6 text-sm">
            <span className="flex items-center gap-2">
              DS <TriBadge value={dns.dnssec?.ds_present} />
            </span>
            <span className="flex items-center gap-2">
              DNSKEY <TriBadge value={dns.dnssec?.dnskey_present} />
            </span>
          </div>
        </Card>
        <Card className="space-y-3">
          <div className="flex items-center justify-between">
            <CardTitle>{t("dnsTab.caa")}</CardTitle>
            <TriBadge value={dns.caa?.present} />
          </div>
          {dns.caa?.found_at && (
            <p className="text-sm text-secondary">
              {t("dnsTab.inheritedFrom", { name: dns.caa.found_at })}
            </p>
          )}
          <MonoList values={dns.caa?.records} />
        </Card>
      </div>
      <h2 className="font-medium">{t("dnsTab.records")}</h2>
      <DataTable
        data={rows}
        columns={columns}
        template="5rem minmax(9rem,1fr) minmax(14rem,3fr) 4rem"
        label={t("dnsTab.records")}
      />
    </div>
  );
}
