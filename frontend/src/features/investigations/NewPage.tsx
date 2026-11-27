import { Lock, ShieldCheck } from "lucide-react";
import { useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { useNavigate, useSearchParams } from "react-router-dom";

import { investigationPath } from "@/app/nav";
import { Badge } from "@/components/shared/badges";
import { PageHeader } from "@/components/shared/layout";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { createErrorMessage } from "@/lib/api/errors";
import { useCreateInvestigation } from "@/lib/api/hooks";
import { cn } from "@/lib/utils";

const TIERS = [
  { id: 0, locked: false },
  { id: 1, locked: false },
  { id: 2, locked: true },
] as const;

export default function NewPage() {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const [domain, setDomain] = useState(params.get("domain") ?? "");
  const [empty, setEmpty] = useState(false);
  const create = useCreateInvestigation();

  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (!domain.trim()) {
      setEmpty(true);
      return;
    }
    create.mutate(domain, {
      onSuccess: (investigation) => navigate(investigationPath(investigation.id)),
    });
  };

  let error: string | null = null;
  if (empty) error = t("domainErrors.empty");
  else if (create.error) error = createErrorMessage(create.error);

  return (
    <div className="mx-auto max-w-3xl space-y-8">
      <PageHeader title={t("new.title")} description={t("new.subtitle")} />
      <form onSubmit={submit} noValidate className="space-y-2">
        <label htmlFor="domain" className="text-sm font-medium">
          {t("new.label")}
        </label>
        <div className="flex flex-col gap-3 sm:flex-row">
          <Input
            id="domain"
            value={domain}
            onChange={(event) => {
              setDomain(event.target.value);
              setEmpty(false);
              create.reset();
            }}
            placeholder={t("new.placeholder")}
            autoFocus
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            aria-invalid={Boolean(error)}
            aria-describedby={error ? "domain-error" : "domain-hint"}
            className={cn("h-12 font-mono text-base", error && "border-severity-critical")}
          />
          <Button type="submit" size="lg" className="h-12" disabled={create.isPending}>
            {t(create.isPending ? "new.submitting" : "new.submit")}
          </Button>
        </div>
        {error && (
          <p id="domain-error" role="alert" className="text-sm text-severity-critical">
            {error}
          </p>
        )}
        <p id="domain-hint" className="text-sm text-subtle">
          {t("new.authorized")}
        </p>
      </form>

      <section className="space-y-3" aria-labelledby="tiers-heading">
        <h2 id="tiers-heading" className="text-sm font-medium text-secondary">
          {t("new.tiers")}
        </h2>
        <div className="grid gap-3 md:grid-cols-3">
          {TIERS.map(({ id, locked }) => {
            const Icon = locked ? Lock : ShieldCheck;
            return (
              <Card key={id} className={cn("space-y-3", locked && "border-dashed")}>
                <div className="flex items-center justify-between">
                  <Icon
                    className={cn("size-4", locked ? "text-subtle" : "text-primary")}
                    aria-hidden
                  />
                  <Badge>{t(locked ? "new.locked" : "new.enabled")}</Badge>
                </div>
                <h3 className="text-sm font-medium">{t(`new.tier${id}Title`)}</h3>
                <p className="text-sm text-secondary">{t(`new.tier${id}`)}</p>
              </Card>
            );
          })}
        </div>
      </section>
    </div>
  );
}
