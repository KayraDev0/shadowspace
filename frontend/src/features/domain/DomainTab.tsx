import { Globe } from "lucide-react";
import { useTranslation } from "react-i18next";

import { Badge } from "@/components/shared/badges";
import { FactList, MonoList, OptionalMono, TriBadge } from "@/components/shared/facts";
import { EmptyState } from "@/components/shared/layout";
import { Card, CardTitle } from "@/components/ui/card";
import { DomainHistory } from "@/features/domain/DomainHistory";
import { useCurrentInvestigation } from "@/features/investigations/context";
import { useLanguage } from "@/i18n";
import { formatDate } from "@/lib/format";

export default function DomainTab() {
  const { t } = useTranslation();
  const language = useLanguage();
  const { domain, investigation } = useCurrentInvestigation();
  const history = (
    <DomainHistory
      domain={investigation.domain}
      currentId={investigation.id}
      currentCreated={investigation.created_at}
    />
  );

  if (domain.found !== true) {
    return (
      <div className="space-y-6">
        <EmptyState
          icon={Globe}
          title={t(domain.found === false ? "domainTab.notFound" : "domainTab.unavailable")}
        />
        {history}
      </div>
    );
  }

  const days = (value: number | null | undefined) =>
    value === null || value === undefined ? "—" : t("common.days", { count: value });
  const registrantValue = (value: string | null | undefined) =>
    value === "redacted" ? <Badge>{t("common.redacted")}</Badge> : (value ?? "—");
  const registrant = domain.registrant ?? {};

  return (
    <div className="space-y-6">
      <div className="grid items-start gap-4 xl:grid-cols-2">
        <Card>
          <CardTitle>{t("domainTab.registration")}</CardTitle>
          <FactList
            items={[
              [t("table.domain"), <OptionalMono value={domain.registrable_domain} />],
              [t("domainTab.registrar"), domain.registrar ?? "—"],
              [t("domainTab.ianaId"), <OptionalMono value={domain.registrar_iana_id} />],
              [t("domainTab.created"), formatDate(domain.created_at, language)],
              [t("domainTab.updated"), formatDate(domain.updated_at, language)],
              [t("domainTab.expires"), formatDate(domain.expires_at, language)],
              [t("domainTab.age"), days(domain.age_days)],
              [t("domainTab.remaining"), days(domain.days_until_expiry)],
              [t("domainTab.delegationSigned"), <TriBadge value={domain.delegation_signed} />],
              [t("domainTab.source"), domain.source?.toUpperCase() ?? "—"],
            ]}
          />
        </Card>
        <div className="space-y-4">
          <Card>
            <CardTitle>{t("domainTab.registrant")}</CardTitle>
            <FactList
              items={[
                [t("domainTab.fullName"), registrantValue(registrant.name)],
                [t("domainTab.organization"), registrantValue(registrant.organization)],
                [t("domainTab.emailAddress"), registrantValue(registrant.email)],
                [t("domainTab.country"), registrantValue(registrant.country)],
              ]}
            />
          </Card>
          <Card>
            <CardTitle>{t("domainTab.nameservers")}</CardTitle>
            <div className="mt-3">
              <MonoList values={domain.nameservers} />
            </div>
          </Card>
          <Card>
            <CardTitle>{t("domainTab.statuses")}</CardTitle>
            <div className="mt-3">
              <MonoList values={domain.statuses} />
            </div>
          </Card>
        </div>
      </div>
      {history}
    </div>
  );
}
