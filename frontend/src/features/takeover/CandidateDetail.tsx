import { useTranslation } from "react-i18next";

import { Badge } from "@/components/shared/badges";
import { MonoValue } from "@/components/shared/MonoValue";
import type { TakeoverCandidate } from "@/lib/api/facts";
import { TAKEOVER_STATES } from "@/lib/phase3";
import { SEVERITY_BADGE } from "@/lib/severity";

/** One candidate: where the CNAME chain goes and why it is listed. */
export function CandidateDetail({ candidate }: { candidate: TakeoverCandidate }) {
  const { t } = useTranslation();
  const service = candidate.service ?? t("takeover.unknownService");
  return (
    <div className="space-y-2">
      <p className="flex flex-wrap items-center gap-1.5">
        <MonoValue value={candidate.host} />
        <Badge className={SEVERITY_BADGE[TAKEOVER_STATES[candidate.state]]}>
          {t(`severity.${TAKEOVER_STATES[candidate.state]}`)}
        </Badge>
        <Badge className="border border-dashed bg-transparent text-foreground">
          {t("takeover.unverified")}
        </Badge>
      </p>
      <div>
        <p className="text-xs text-subtle">{t("takeover.chain")}</p>
        <ol className="flex flex-wrap items-start gap-x-2 gap-y-1">
          {[candidate.host, ...candidate.chain].map((name, index) => (
            <li key={`${index}:${name}`} className="flex min-w-0 gap-2">
              {index > 0 && (
                <span aria-hidden className="text-subtle">
                  →
                </span>
              )}
              <span className="font-mono text-[13px] break-all">{name}</span>
            </li>
          ))}
        </ol>
      </div>
      <p className="text-secondary">
        {t(`takeover.reason.${candidate.state}`, { service, target: candidate.target })}
        {candidate.service_status && ` ${t(`takeover.serviceStatus.${candidate.service_status}`)}`}
      </p>
      {candidate.state === "fingerprint" && (
        <p className="font-mono text-[13px] break-all text-subtle">{candidate.evidence}</p>
      )}
    </div>
  );
}
