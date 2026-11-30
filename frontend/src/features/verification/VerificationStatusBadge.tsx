import { useTranslation } from "react-i18next";

import { cn } from "@/lib/utils";
import type { VerificationDisplay } from "@/lib/verification";

/** Not a severity: colour only backs up the text. */
const STYLE: Record<VerificationDisplay, [string, string]> = {
  pending: ["bg-elevated text-secondary", "bg-subtle"],
  verified: ["bg-emerald-500/12 text-emerald-400", "bg-emerald-400"],
  expired: ["border border-dashed bg-transparent text-secondary", "bg-subtle"],
  revoked: ["border border-dashed bg-transparent text-secondary", "bg-subtle"],
  failed: ["bg-severity-medium/12 text-severity-medium", "bg-severity-medium"],
};

export function VerificationStatusBadge({ status }: { status: VerificationDisplay }) {
  const { t } = useTranslation();
  const [badge, dot] = STYLE[status];
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-md px-2 py-0.5 text-xs font-medium whitespace-nowrap",
        badge,
      )}
    >
      <span className={cn("size-1.5 rounded-full", dot)} aria-hidden />
      {t(`verification.status.${status}`)}
    </span>
  );
}
