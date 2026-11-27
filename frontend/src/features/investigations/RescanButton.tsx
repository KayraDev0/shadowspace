import * as Dialog from "@radix-ui/react-dialog";
import { RotateCw, TriangleAlert } from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";

import { Button } from "@/components/ui/button";
import { LimitChanges } from "@/features/investigations/LimitChanges";
import type { ChangedLimit } from "@/lib/api/types";

/**
 * A new scan always runs with the current settings. When those differ from what this
 * scan ran with, it may contact more hosts, so the user has to agree first.
 */
export function RescanButton({
  changed,
  disabled,
  onRescan,
}: {
  changed: ChangedLimit[];
  disabled: boolean;
  onRescan: () => void;
}) {
  const { t } = useTranslation();
  const [asking, setAsking] = useState(false);
  return (
    <>
      <Button
        variant="outline"
        size="sm"
        onClick={() => (changed.length ? setAsking(true) : onRescan())}
        disabled={disabled}
        aria-haspopup={changed.length ? "dialog" : undefined}
      >
        <RotateCw aria-hidden />
        {t("scan.rescan")}
      </Button>
      <Dialog.Root open={asking} onOpenChange={setAsking}>
        <Dialog.Portal>
          <Dialog.Overlay className="fixed inset-0 z-40 bg-black/60" />
          <Dialog.Content className="fixed top-1/2 left-1/2 z-50 max-h-[90vh] w-[calc(100%-2rem)] max-w-lg -translate-x-1/2 -translate-y-1/2 space-y-4 overflow-y-auto rounded-lg border bg-surface p-6 text-sm">
            <Dialog.Title className="flex items-start gap-2 text-base font-semibold">
              <TriangleAlert className="mt-0.5 size-5 shrink-0 text-severity-medium" aria-hidden />
              {t("rescan.title")}
            </Dialog.Title>
            <Dialog.Description className="text-secondary">
              {t("rescan.description")}
            </Dialog.Description>
            <LimitChanges changed={changed} />
            <div className="flex flex-wrap justify-end gap-2">
              {/* First in the dialog, so it gets the focus: Enter does not start a scan. */}
              <Dialog.Close asChild>
                <Button variant="outline" size="sm">
                  {t("rescan.cancel")}
                </Button>
              </Dialog.Close>
              <Button
                size="sm"
                onClick={() => {
                  setAsking(false);
                  onRescan();
                }}
              >
                {t("rescan.confirm")}
              </Button>
            </div>
          </Dialog.Content>
        </Dialog.Portal>
      </Dialog.Root>
    </>
  );
}
