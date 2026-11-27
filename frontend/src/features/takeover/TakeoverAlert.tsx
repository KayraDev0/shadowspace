import { TriangleAlert } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import { investigationPath } from "@/app/nav";
import { Button } from "@/components/ui/button";
import { CandidateDetail } from "@/features/takeover/CandidateDetail";
import type { TakeoverFacts } from "@/lib/api/facts";
import { TAKEOVER_STATES, takeoverCandidates, takeoverCount } from "@/lib/phase3";
import { SEVERITY_COLOR } from "@/lib/severity";

const SHOWN = 3;

/** Shown above everything else, and only when there is a candidate. */
export function TakeoverAlert({
  investigationId,
  facts,
}: {
  investigationId: string;
  facts: TakeoverFacts;
}) {
  const { t } = useTranslation();
  const candidates = takeoverCandidates(facts);
  const total = takeoverCount(facts);
  const [worst] = candidates;
  if (!worst) return null;
  const color = SEVERITY_COLOR[TAKEOVER_STATES[worst.state]];
  return (
    <section
      aria-labelledby="takeover-alert"
      className="space-y-4 rounded-lg border-2 bg-surface p-5 text-sm"
      style={{ borderColor: color }}
    >
      <div>
        <h2 id="takeover-alert" className="flex items-center gap-2 text-base font-semibold">
          <TriangleAlert className="size-5 shrink-0" style={{ color }} aria-hidden />
          {t("takeover.alertTitle", { count: total })}
        </h2>
        <p className="mt-1 text-secondary">{t("takeover.alertNote")}</p>
      </div>
      <ul className="space-y-4">
        {candidates.slice(0, SHOWN).map((candidate) => (
          <li key={`${candidate.state}:${candidate.host}`} className="border-t pt-4">
            <CandidateDetail candidate={candidate} />
          </li>
        ))}
      </ul>
      <Button asChild variant="outline" size="sm">
        <Link to={`${investigationPath(investigationId, "findings")}?category=takeover`}>
          {t("takeover.seeFindings", { count: total })}
        </Link>
      </Button>
    </section>
  );
}
