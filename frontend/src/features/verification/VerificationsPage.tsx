import { ArrowLeft, CircleCheck, RefreshCw, ShieldCheck, TriangleAlert } from "lucide-react";
import { useState, type FormEvent, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { Link, useSearchParams } from "react-router-dom";

import { newScanPath } from "@/app/nav";
import { ConfirmDialog } from "@/components/shared/ConfirmDialog";
import { EmptyState, ErrorState, PageHeader } from "@/components/shared/layout";
import { MonoValue } from "@/components/shared/MonoValue";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { RecordPanel } from "@/features/verification/RecordPanel";
import { VerificationStatusBadge } from "@/features/verification/VerificationStatusBadge";
import { useLanguage } from "@/i18n";
import { verificationErrorMessage } from "@/lib/api/errors";
import {
  useCreateVerification,
  useRevokeVerification,
  useVerifications,
  useVerifyDomain,
} from "@/lib/api/hooks";
import type { Verification, VerificationCreated } from "@/lib/api/types";
import { formatDateTime } from "@/lib/format";
import { cn } from "@/lib/utils";
import { displayStatus } from "@/lib/verification";

type Feedback = { domain: string; ok: boolean; text: string };
type Pending = { kind: "revoke" | "regenerate"; domain: string };

function FeedbackText({ feedback }: { feedback: Feedback | null }) {
  if (!feedback) return null;
  const Icon = feedback.ok ? CircleCheck : TriangleAlert;
  return (
    <p className={cn("flex gap-2", feedback.ok ? "text-emerald-400" : "text-foreground")}>
      <Icon
        className={cn("mt-0.5 size-4 shrink-0", !feedback.ok && "text-severity-medium")}
        aria-hidden
      />
      <span>{feedback.text}</span>
    </p>
  );
}

export default function VerificationsPage() {
  const { t, i18n } = useTranslation();
  const language = useLanguage();
  const [params] = useSearchParams();
  const [domain, setDomain] = useState(params.get("domain") ?? "");
  const [created, setCreated] = useState<VerificationCreated | null>(null);
  const [feedback, setFeedback] = useState<Feedback | null>(null);
  const [pending, setPending] = useState<Pending | null>(null);
  const list = useVerifications();
  const create = useCreateVerification();
  const verify = useVerifyDomain();
  const revoke = useRevokeVerification();

  const lastError = (code: string | null) => {
    const key = `verification.lastErrors.${code}`;
    return code && i18n.exists(key) ? t(key as never) : t("verification.notYet");
  };

  const generate = (name: string) => {
    setFeedback(null);
    create.mutate(name.trim(), {
      onSuccess: (result) => {
        setCreated(result);
        setDomain("");
      },
    });
  };

  const runVerify = (name: string) => {
    setFeedback(null);
    verify.mutate(name, {
      onSuccess: (result) => {
        const ok = result.status === "verified";
        setFeedback({
          domain: name,
          ok,
          text: ok ? t("verification.verified", { domain: name }) : lastError(result.last_error),
        });
        if (ok && created?.domain === name) setCreated(null);
      },
      onError: (cause) =>
        setFeedback({ domain: name, ok: false, text: verificationErrorMessage(cause) }),
    });
  };

  const confirm = () => {
    if (!pending) return;
    const { kind, domain: name } = pending;
    setPending(null);
    if (kind === "regenerate") generate(name);
    else
      revoke.mutate(name, {
        onSuccess: () => {
          if (created?.domain === name) setCreated(null);
        },
        onError: (cause) =>
          setFeedback({ domain: name, ok: false, text: verificationErrorMessage(cause) }),
      });
  };

  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (domain.trim()) generate(domain);
  };

  const items = list.data?.items ?? [];
  const busy = verify.isPending ? verify.variables : undefined;

  return (
    <div className="max-w-5xl space-y-6">
      <Link
        to="/settings"
        className="inline-flex items-center gap-1.5 text-sm text-secondary hover:text-foreground"
      >
        <ArrowLeft className="size-4" aria-hidden />
        {t("verification.back")}
      </Link>
      <PageHeader title={t("verification.title")} description={t("verification.description")} />

      <Card className="space-y-3">
        <h2 className="font-medium">{t("verification.addTitle")}</h2>
        <form onSubmit={submit} noValidate className="flex flex-col gap-3 sm:flex-row">
          <label htmlFor="verify-domain" className="sr-only">
            {t("verification.domainLabel")}
          </label>
          <Input
            id="verify-domain"
            value={domain}
            onChange={(event) => {
              setDomain(event.target.value);
              create.reset();
            }}
            placeholder="example.com"
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            aria-invalid={create.isError}
            aria-describedby={create.isError ? "verify-domain-error" : undefined}
            className="font-mono sm:max-w-sm"
          />
          <Button type="submit" disabled={create.isPending || !domain.trim()}>
            {t(create.isPending ? "verification.creating" : "verification.add")}
          </Button>
        </form>
        {create.isError && (
          <p id="verify-domain-error" role="alert" className="text-sm text-severity-critical">
            {verificationErrorMessage(create.error)}
          </p>
        )}
      </Card>

      {created && (
        <RecordPanel
          created={created}
          verifying={busy === created.domain}
          onVerify={() => runVerify(created.domain)}
          feedback={feedback?.domain === created.domain && <FeedbackText feedback={feedback} />}
        />
      )}

      {list.isPending ? (
        <div className="space-y-2" role="status" aria-label={t("common.loading")}>
          <Skeleton className="h-10" />
          <Skeleton className="h-14" />
          <Skeleton className="h-14" />
        </div>
      ) : list.isError ? (
        <ErrorState onRetry={() => void list.refetch()} />
      ) : items.length === 0 ? (
        <EmptyState
          icon={ShieldCheck}
          title={t("verification.emptyTitle")}
          description={t("verification.emptyDescription")}
        />
      ) : (
        <div className="overflow-x-auto rounded-lg border">
          <table className="w-full text-sm">
            <thead className="bg-surface text-left text-xs text-secondary">
              <tr>
                {(
                  [
                    "domain",
                    "status",
                    "verifiedAt",
                    "expiresAt",
                    "lastChecked",
                    "verifiedBy",
                    "actions",
                  ] as const
                ).map((column) => (
                  <th
                    key={column}
                    scope="col"
                    className="px-4 py-2.5 font-medium whitespace-nowrap"
                  >
                    {t(`verification.column.${column}`)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {items.map((item) => (
                <Row
                  key={item.id}
                  item={item}
                  language={language}
                  verifying={busy === item.domain}
                  onVerify={() => runVerify(item.domain)}
                  onRevoke={() => setPending({ kind: "revoke", domain: item.domain })}
                  onRegenerate={() => setPending({ kind: "regenerate", domain: item.domain })}
                  errorText={item.last_error ? lastError(item.last_error) : null}
                  feedback={
                    feedback?.domain === item.domain && created?.domain !== item.domain ? (
                      <FeedbackText feedback={feedback} />
                    ) : null
                  }
                />
              ))}
            </tbody>
          </table>
        </div>
      )}

      <ConfirmDialog
        open={pending !== null}
        onOpenChange={(open) => !open && setPending(null)}
        icon={<TriangleAlert className="mt-0.5 size-5 shrink-0 text-severity-medium" aria-hidden />}
        title={t(
          pending?.kind === "regenerate"
            ? "verification.regenerateTitle"
            : "verification.revokeTitle",
          { domain: pending?.domain ?? "" },
        )}
        description={t(
          pending?.kind === "regenerate"
            ? "verification.regenerateDescription"
            : "verification.revokeDescription",
        )}
        cancelLabel={t("verification.revokeCancel")}
        confirmLabel={t(
          pending?.kind === "regenerate"
            ? "verification.regenerateConfirm"
            : "verification.revokeConfirm",
        )}
        onConfirm={confirm}
      />
    </div>
  );
}

function Row({
  item,
  language,
  verifying,
  onVerify,
  onRevoke,
  onRegenerate,
  errorText,
  feedback,
}: {
  item: Verification;
  language: string;
  verifying: boolean;
  onVerify: () => void;
  onRevoke: () => void;
  onRegenerate: () => void;
  errorText: string | null;
  feedback: ReactNode;
}) {
  const { t } = useTranslation();
  const status = displayStatus(item);
  const date = (value: string | null) => formatDateTime(value, language);
  const showError = status === "failed" && errorText;
  return (
    <tr className="align-top">
      <td className="px-4 py-3">
        <MonoValue value={item.domain} />
        {(showError || feedback) && (
          <div className="mt-2 max-w-md space-y-1 text-xs">
            {feedback ??
              (showError && (
                <p className="text-secondary">
                  <span className="text-foreground">{t("verification.lastError")}:</span>{" "}
                  {errorText}
                </p>
              ))}
          </div>
        )}
      </td>
      <td className="px-4 py-3">
        <VerificationStatusBadge status={status} />
      </td>
      <td className="px-4 py-3 whitespace-nowrap text-secondary">{date(item.verified_at)}</td>
      <td className="px-4 py-3 whitespace-nowrap text-secondary">{date(item.expires_at)}</td>
      <td className="px-4 py-3 whitespace-nowrap text-secondary">{date(item.last_checked_at)}</td>
      <td className="px-4 py-3">
        {item.verified_by ? (
          <span className="font-mono text-[13px] break-all">{item.verified_by}</span>
        ) : (
          <span className="text-secondary">{t("verification.never")}</span>
        )}
      </td>
      <td className="px-4 py-3">
        <div className="flex flex-wrap justify-end gap-2">
          {(status === "pending" || status === "failed") && (
            <Button size="sm" onClick={onVerify} disabled={verifying}>
              {t(verifying ? "verification.verifying" : "verification.verify")}
            </Button>
          )}
          {status === "verified" && (
            <Button size="sm" variant="outline" asChild>
              <Link to={newScanPath(item.domain, 2)}>{t("verification.startScan")}</Link>
            </Button>
          )}
          {status !== "verified" && (
            <Button size="sm" variant="outline" onClick={onRegenerate}>
              <RefreshCw aria-hidden />
              {t("verification.regenerate")}
            </Button>
          )}
          {(status === "verified" || status === "pending" || status === "failed") && (
            <Button size="sm" variant="ghost" onClick={onRevoke}>
              {t("verification.revoke")}
            </Button>
          )}
        </div>
      </td>
    </tr>
  );
}
