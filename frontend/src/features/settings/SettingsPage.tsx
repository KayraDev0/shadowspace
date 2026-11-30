import { ChevronRight, ShieldCheck } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import { VERIFICATIONS_PATH } from "@/app/nav";
import { PageHeader } from "@/components/shared/layout";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { setLanguage, useLanguage } from "@/i18n";

const LANGUAGES = [
  { id: "tr", label: "Türkçe" },
  { id: "en", label: "English" },
] as const;

export default function SettingsPage() {
  const { t } = useTranslation();
  const current = useLanguage();
  return (
    <div className="max-w-2xl space-y-6">
      <PageHeader title={t("nav.settings")} />
      <Card className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="font-medium">{t("settings.language")}</h2>
          <p className="text-sm text-secondary">{t("settings.languageDescription")}</p>
        </div>
        <div role="group" aria-label={t("settings.language")} className="flex gap-2">
          {LANGUAGES.map((language) => (
            <Button
              key={language.id}
              variant={current === language.id ? "default" : "outline"}
              size="sm"
              aria-pressed={current === language.id}
              onClick={() => setLanguage(language.id)}
            >
              {language.label}
            </Button>
          ))}
        </div>
      </Card>
      <Card className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex gap-3">
          <ShieldCheck className="mt-0.5 size-4 shrink-0 text-secondary" aria-hidden />
          <div>
            <h2 className="font-medium">{t("settings.domains")}</h2>
            <p className="text-sm text-secondary">{t("settings.domainsDescription")}</p>
          </div>
        </div>
        <Button variant="outline" size="sm" asChild>
          <Link to={VERIFICATIONS_PATH}>
            {t("settings.manage")}
            <ChevronRight aria-hidden />
          </Link>
        </Button>
      </Card>
    </div>
  );
}
