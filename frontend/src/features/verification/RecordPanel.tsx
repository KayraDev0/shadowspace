import { TriangleAlert } from "lucide-react";
import { useTranslation } from "react-i18next";

import { MonoValue } from "@/components/shared/MonoValue";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import type { VerificationCreated } from "@/lib/api/types";
import { shortRecordName } from "@/lib/verification";

/** The TXT record to add, shown once right after a token was generated, with the steps. */
export function RecordPanel({
  created,
  onVerify,
  verifying,
  feedback,
}: {
  created: VerificationCreated;
  onVerify: () => void;
  verifying: boolean;
  feedback?: React.ReactNode;
}) {
  const { t } = useTranslation();
  const short = shortRecordName(created.record_name, created.domain);
  return (
    <Card className="space-y-5" aria-labelledby="record-title">
      <div className="space-y-1">
        <h2 id="record-title" className="font-medium">
          {t("verification.record.title")} · <span className="font-mono">{created.domain}</span>
        </h2>
      </div>

      <div
        role="alert"
        className="flex gap-3 rounded-md border !border-severity-medium/40 bg-severity-medium/10 px-4 py-3 text-sm"
      >
        <TriangleAlert className="mt-0.5 size-4 shrink-0 text-severity-medium" aria-hidden />
        <div className="space-y-1">
          <p className="font-medium text-foreground">{t("verification.record.warning")}</p>
          <p className="text-secondary">{t("verification.record.warningDetail")}</p>
        </div>
      </div>

      <dl className="grid gap-x-6 gap-y-3 text-sm sm:grid-cols-[8rem_1fr]">
        <dt className="text-secondary">{t("verification.record.type")}</dt>
        <dd className="font-mono text-[13px]">TXT</dd>
        <dt className="text-secondary">{t("verification.record.name")}</dt>
        <dd className="min-w-0">
          <MonoValue value={created.record_name} />
        </dd>
        <dt className="text-secondary">{t("verification.record.value")}</dt>
        <dd className="min-w-0">
          <MonoValue value={created.record_value} />
        </dd>
      </dl>

      <section className="space-y-2" aria-labelledby="steps-title">
        <h3 id="steps-title" className="text-sm font-medium">
          {t("verification.steps.title")}
        </h3>
        <ol className="list-inside list-decimal space-y-1.5 text-sm text-secondary marker:text-subtle">
          <li>{t("verification.steps.one")}</li>
          <li>{t("verification.steps.two", { short })}</li>
          <li>{t("verification.steps.three")}</li>
          <li>{t("verification.steps.four")}</li>
        </ol>
        <p className="text-xs text-secondary">{t("verification.steps.keep")}</p>
      </section>

      <div className="flex flex-wrap items-center gap-3">
        <Button onClick={onVerify} disabled={verifying}>
          {t(verifying ? "verification.verifying" : "verification.verify")}
        </Button>
        <div aria-live="polite" className="min-w-0 flex-1 text-sm">
          {feedback}
        </div>
      </div>
    </Card>
  );
}
