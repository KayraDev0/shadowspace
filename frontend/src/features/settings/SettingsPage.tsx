import { useTranslation } from "react-i18next";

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
    </div>
  );
}
