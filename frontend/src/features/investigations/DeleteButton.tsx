import { Trash2 } from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";

import { ConfirmDialog } from "@/components/shared/ConfirmDialog";
import { Button } from "@/components/ui/button";
import { useLanguage } from "@/i18n";
import { ApiError } from "@/lib/api/client";
import { useDeleteInvestigation } from "@/lib/api/hooks";
import type { InvestigationSummary } from "@/lib/api/types";
import { formatDateTime } from "@/lib/format";

/**
 * Deletes a finished scan after a confirmation. `compact` is the icon-only form for table rows.
 * A running scan cannot be deleted (the API refuses it too); it has to be stopped first.
 */
export function DeleteButton({
  investigation,
  compact = false,
  onDeleted,
}: {
  investigation: Pick<InvestigationSummary, "id" | "domain" | "created_at" | "status">;
  compact?: boolean;
  onDeleted?: () => void;
}) {
  const { t } = useTranslation();
  const language = useLanguage();
  const [asking, setAsking] = useState(false);
  const remove = useDeleteInvestigation();
  const active = investigation.status === "pending" || investigation.status === "running";
  const label = t("deleteScan.label", { domain: investigation.domain });

  const error =
    remove.error instanceof ApiError && remove.error.code === "investigation_running"
      ? t("deleteScan.running")
      : remove.error
        ? t("deleteScan.failed")
        : null;

  return (
    <>
      {compact ? (
        <Button
          variant="ghost"
          size="icon"
          className="size-8 text-secondary hover:text-severity-critical-text"
          onClick={(event) => {
            // Inside a clickable table row.
            event.stopPropagation();
            setAsking(true);
          }}
          onKeyDown={(event) => event.stopPropagation()}
          disabled={active || remove.isPending}
          aria-label={label}
          title={active ? t("deleteScan.running") : label}
          aria-haspopup="dialog"
        >
          <Trash2 aria-hidden />
        </Button>
      ) : (
        <Button
          variant="outline"
          onClick={() => setAsking(true)}
          disabled={active || remove.isPending}
          aria-haspopup="dialog"
          title={active ? t("deleteScan.running") : undefined}
        >
          <Trash2 aria-hidden />
          {t(remove.isPending ? "deleteScan.deleting" : "deleteScan.button")}
        </Button>
      )}
      <ConfirmDialog
        open={asking}
        onOpenChange={(open) => {
          setAsking(open);
          if (open) remove.reset();
        }}
        icon={<Trash2 className="mt-0.5 size-5 shrink-0 text-severity-critical-text" aria-hidden />}
        title={t("deleteScan.title")}
        description={t("deleteScan.description", {
          domain: investigation.domain,
          date: formatDateTime(investigation.created_at, language),
        })}
        cancelLabel={t("deleteScan.cancel")}
        confirmLabel={t(remove.isPending ? "deleteScan.deleting" : "deleteScan.confirm")}
        confirmDisabled={remove.isPending}
        onConfirm={() =>
          remove.mutate(investigation.id, {
            onSuccess: () => {
              setAsking(false);
              onDeleted?.();
            },
          })
        }
      >
        <p className="text-secondary">{t("deleteScan.detail")}</p>
        {error && (
          <p role="alert" className="text-severity-critical-text">
            {error}
          </p>
        )}
      </ConfirmDialog>
    </>
  );
}
