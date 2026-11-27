import { useTranslation } from "react-i18next";

import { Badge } from "@/components/shared/badges";
import { FactList, MonoList, OptionalMono, TriBadge } from "@/components/shared/facts";
import { MonoValue } from "@/components/shared/MonoValue";
import { Card, CardTitle } from "@/components/ui/card";
import { useCurrentInvestigation } from "@/features/investigations/context";
import type { TaggedRecordFacts, Tri } from "@/lib/api/facts";

function Section({
  title,
  present,
  children,
}: {
  title: string;
  present: Tri;
  children: React.ReactNode;
}) {
  return (
    <Card>
      <div className="mb-2 flex items-center justify-between">
        <CardTitle>{title}</CardTitle>
        <TriBadge value={present} />
      </div>
      {children}
    </Card>
  );
}

function TaggedSection({ title, facts }: { title: string; facts: TaggedRecordFacts | undefined }) {
  return (
    <Section title={title} present={facts?.present}>
      <MonoList values={facts?.records} />
    </Section>
  );
}

export default function EmailTab() {
  const { t } = useTranslation();
  const { email } = useCurrentInvestigation();
  const { spf = {}, dmarc = {}, dkim = {}, mx = {} } = email;

  const lookups =
    spf.lookup_count === null || spf.lookup_count === undefined
      ? "—"
      : spf.lookup_complete === false
        ? t("emailTab.atLeast", { count: spf.lookup_count })
        : String(spf.lookup_count);

  return (
    <div className="grid items-start gap-4 xl:grid-cols-2">
      <Section title={t("emailTab.spf")} present={spf.present}>
        {(spf.record_count ?? 0) > 1 && (
          <p className="mb-2 text-sm text-severity-medium">
            {t("emailTab.multiple", { count: spf.record_count ?? 0 })}
          </p>
        )}
        <MonoList values={spf.records} />
        <FactList
          items={[
            [t("emailTab.allMechanism"), <OptionalMono value={spf.all} />],
            [t("emailTab.lookups"), lookups],
          ]}
        />
        {Boolean(spf.problems?.length) && <MonoList values={spf.problems} />}
      </Section>

      <Section title={t("emailTab.dmarc")} present={dmarc.present}>
        {dmarc.valid === false && dmarc.present && (
          <p className="mb-2 text-sm text-severity-medium">{t("emailTab.invalid")}</p>
        )}
        {dmarc.inherited && dmarc.found_at && (
          <p className="mb-2 text-sm text-secondary">
            {t("emailTab.inherited", { name: dmarc.found_at })}
          </p>
        )}
        <MonoList values={dmarc.records} />
        <FactList
          items={[
            [t("emailTab.policy"), <OptionalMono value={dmarc.policy} />],
            [
              t("emailTab.pct"),
              dmarc.pct === null || dmarc.pct === undefined ? "—" : `${dmarc.pct}%`,
            ],
            [t("emailTab.rua"), <MonoList values={dmarc.rua} />],
            [t("emailTab.ruf"), <MonoList values={dmarc.ruf} />],
          ]}
        />
      </Section>

      <Card>
        <div className="mb-2 flex items-center justify-between gap-3">
          <CardTitle>{t("emailTab.dkim")}</CardTitle>
          <TriBadge
            value={dkim.found}
            yes={t("emailTab.dkimFound")}
            no={t("emailTab.dkimNotFound")}
          />
        </div>
        <p className="text-sm text-secondary">{t("emailTab.dkimNote")}</p>
        {dkim.selectors?.map((item) => (
          <div key={`${item.selector}:${item.record}`} className="mt-3 space-y-1">
            <p className="flex items-center gap-2 font-mono text-[13px]">
              {item.selector}
              {item.revoked && <Badge>{t("emailTab.revoked")}</Badge>}
            </p>
            <MonoValue value={item.record} className="text-secondary" />
          </div>
        ))}
        <FactList
          items={[
            [
              t("emailTab.checked"),
              <span className="font-mono text-[13px]">{dkim.checked?.join(", ") ?? "—"}</span>,
            ],
          ]}
        />
      </Card>

      <div className="space-y-4">
        <Section title={t("emailTab.mx")} present={mx.present}>
          {mx.null_mx ? (
            <p className="text-sm text-secondary">{t("emailTab.nullMx")}</p>
          ) : mx.present === false ? (
            <p className="text-sm text-secondary">{t("emailTab.noMx")}</p>
          ) : (
            <MonoList values={mx.hosts} />
          )}
        </Section>
        <TaggedSection title={t("emailTab.mtaSts")} facts={email.mta_sts} />
        <TaggedSection title={t("emailTab.tlsRpt")} facts={email.tls_rpt} />
      </div>
    </div>
  );
}
