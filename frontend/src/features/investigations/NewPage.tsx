import { Lock, ShieldCheck, ShieldHalf } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { Link, useNavigate, useSearchParams } from "react-router-dom";

import { investigationPath, verificationsPath } from "@/app/nav";
import { PageHeader } from "@/components/shared/layout";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Tier2Dialog } from "@/features/investigations/Tier2Dialog";
import { useLanguage } from "@/i18n";
import { createErrorMessage } from "@/lib/api/errors";
import { useCreateInvestigation, useTier2Eligibility } from "@/lib/api/hooks";
import type { Tier2Eligibility } from "@/lib/api/types";
import { formatDate, looksLikeDomain } from "@/lib/format";
import { cn } from "@/lib/utils";

type Tier = 1 | 2;

/** The domain as the eligibility check should see it, once typing has paused. */
function useSettledDomain(value: string, delay = 400): string {
  const [settled, setSettled] = useState(value);
  useEffect(() => {
    const timer = setTimeout(() => setSettled(value), delay);
    return () => clearTimeout(timer);
  }, [value, delay]);
  return normalize(settled);
}

function normalize(value: string): string {
  const domain = value.trim().toLowerCase().replace(/\.$/, "");
  return looksLikeDomain(domain) ? domain : "";
}

function TierOption({
  tier,
  checked,
  disabled,
  onSelect,
  children,
}: {
  tier: Tier;
  checked: boolean;
  disabled: boolean;
  onSelect: () => void;
  children?: React.ReactNode;
}) {
  const { t } = useTranslation();
  const Icon = disabled ? Lock : tier === 2 ? ShieldHalf : ShieldCheck;
  return (
    <label
      className={cn(
        "flex cursor-pointer gap-3 rounded-lg border bg-surface p-4 transition-colors has-[:focus-visible]:outline-2 has-[:focus-visible]:outline-ring",
        checked ? "!border-primary" : "hover:border-border-hover",
        disabled && "cursor-not-allowed border-dashed",
      )}
    >
      <input
        type="radio"
        name="tier"
        value={tier}
        checked={checked}
        disabled={disabled}
        onChange={onSelect}
        className="sr-only"
      />
      <Icon
        className={cn("mt-0.5 size-4 shrink-0", checked ? "text-primary" : "text-secondary")}
        aria-hidden
      />
      <span className="min-w-0 space-y-1">
        <span className="block text-sm font-medium">{t(`new.tier${tier}Title`)}</span>
        <span className="block text-sm text-secondary">{t(`new.tier${tier}`)}</span>
        {children}
      </span>
    </label>
  );
}

/** Why Tier 2 is locked, with the way to unlock it. */
function Tier2State({
  domain,
  check,
  loading,
}: {
  domain: string;
  check: Tier2Eligibility | undefined;
  loading: boolean;
}) {
  const { t, i18n } = useTranslation();
  const language = useLanguage();
  if (!domain) return <span className="block text-xs text-secondary">{t("new.enterDomain")}</span>;
  if (loading || !check) {
    return <span className="block text-xs text-secondary">{t("new.checking")}</span>;
  }
  if (check.eligible && check.busy) {
    return <span className="block text-xs text-severity-medium">{t("new.busy")}</span>;
  }
  if (check.eligible && !check.verified) {
    // TIER2_REQUIRE_VERIFICATION=false: allowed, at the user's risk.
    return <span className="block text-xs text-severity-medium">{t("new.unverified")}</span>;
  }
  if (check.eligible) {
    return (
      <span className="block text-xs text-emerald-400">
        {t("new.verifiedUntil", {
          date: formatDate(check.verification?.expires_at, language),
        })}
      </span>
    );
  }
  const key = `new.lockedReason.${check.reason}`;
  return (
    <span className="block space-y-1 text-xs">
      <span className="block text-foreground">
        {i18n.exists(key) ? t(key as never, { domain }) : t("new.lockedReason.generic")}
      </span>
      <Link
        to={verificationsPath(domain)}
        className="inline-block rounded text-primary underline-offset-2 hover:underline focus-visible:outline-2 focus-visible:outline-ring"
      >
        {t("new.goVerify")}
      </Link>
    </span>
  );
}

export default function NewPage() {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const [domain, setDomain] = useState(params.get("domain") ?? "");
  const [requested, setRequested] = useState<Tier>(params.get("tier") === "2" ? 2 : 1);
  const [empty, setEmpty] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const create = useCreateInvestigation();
  const settled = useSettledDomain(domain);
  const eligibility = useTier2Eligibility(settled);
  // Only an answer about exactly the domain in the field counts.
  const check = settled && settled === normalize(domain) ? eligibility.data : undefined;
  const available = Boolean(check?.eligible && !check.busy);
  const tier: Tier = requested === 2 && available ? 2 : 1;

  const start = (consent: boolean) =>
    create.mutate(
      { domain, tier, consent },
      { onSuccess: (investigation) => navigate(investigationPath(investigation.id)) },
    );

  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (!domain.trim()) {
      setEmpty(true);
      return;
    }
    if (tier === 2) setConfirming(true);
    else start(false);
  };

  let error: string | null = null;
  if (empty) error = t("domainErrors.empty");
  else if (create.error) error = createErrorMessage(create.error);

  return (
    <div className="mx-auto max-w-3xl space-y-8">
      <PageHeader title={t("new.title")} description={t("new.subtitle")} />
      <form onSubmit={submit} noValidate className="space-y-8">
        <div className="space-y-2">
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
          <p id="domain-hint" className="text-sm text-secondary">
            {t("new.authorized")}
          </p>
        </div>

        <fieldset className="space-y-3">
          <legend className="mb-3 text-sm font-medium text-secondary">{t("new.tierLabel")}</legend>
          <div className="grid gap-3 md:grid-cols-2">
            <TierOption
              tier={1}
              checked={tier === 1}
              disabled={false}
              onSelect={() => setRequested(1)}
            />
            <TierOption
              tier={2}
              checked={tier === 2}
              disabled={!available}
              onSelect={() => setRequested(2)}
            >
              <Tier2State
                domain={settled}
                check={check}
                loading={eligibility.isFetching && !eligibility.data}
              />
            </TierOption>
          </div>
          <p className="text-xs text-secondary">
            {t("new.tier0Title")} — {t("new.tier0")} {t("new.tier0Note")}.
          </p>
        </fieldset>
      </form>

      <Tier2Dialog
        open={confirming}
        onOpenChange={setConfirming}
        domain={domain.trim()}
        estimate={check?.estimate}
        unverified={Boolean(check && !check.verified)}
        starting={create.isPending}
        onConfirm={() => {
          setConfirming(false);
          start(true);
        }}
      />
    </div>
  );
}
