/** Evidence that must be readable without opening the raw evidence panel. */
import { useTranslation } from "react-i18next";

import { ClassicRetry } from "@/components/shared/ClassicRetry";
import { MonoValue } from "@/components/shared/MonoValue";
import { CveList } from "@/features/exposure/CveList";
import { CandidateDetail } from "@/features/takeover/CandidateDetail";
import { useLanguage } from "@/i18n";
import type { Finding } from "@/lib/api/types";
import { formatNumber } from "@/lib/format";
import { isTakeoverCandidate, retriedEvidence } from "@/lib/phase3";
import { strings } from "@/lib/utils";

const SHOWN = 10;

const TAKEOVER_KEY = /^takeover\.\w+\.names$/;
const CVE_KEY = "internetdb.cves.names";

interface CveEntry {
  ip: string;
  cve_count: number;
  cves: string[];
}

function toCveEntries(value: unknown): CveEntry[] {
  if (!Array.isArray(value)) return [];
  return value.flatMap((raw) => {
    const entry = raw as Partial<CveEntry> | null;
    if (typeof entry?.ip !== "string") return [];
    const cves = strings(entry.cves);
    return [{ ip: entry.ip, cves, cve_count: entry.cve_count ?? cves.length }];
  });
}

function More({ total }: { total: number }) {
  const { t } = useTranslation();
  return total > 0 ? (
    <p className="text-xs text-subtle">{t("findings.moreItems", { total })}</p>
  ) : null;
}

export function FindingEvidence({ finding }: { finding: Finding }) {
  const { t } = useTranslation();
  const language = useLanguage();
  const candidates = Object.entries(finding.evidence)
    .filter(([key]) => TAKEOVER_KEY.test(key))
    .flatMap(([, value]) => (Array.isArray(value) ? value.filter(isTakeoverCandidate) : []));
  const addresses = toCveEntries(finding.evidence[CVE_KEY]);

  const retried = retriedEvidence(finding.evidence);

  if (retried.length) {
    return (
      <ul className="mt-4 space-y-2 rounded-md border bg-background p-3 text-sm">
        {retried.slice(0, SHOWN).map(({ host, retry }) => (
          <li key={host}>
            <span className="font-mono text-[13px] break-all">{host}</span>
            <ClassicRetry retry={retry} />
          </li>
        ))}
        <li>
          <More total={retried.length - SHOWN} />
        </li>
      </ul>
    );
  }
  if (candidates.length) {
    return (
      <ul className="mt-4 space-y-4 text-sm">
        {candidates.slice(0, SHOWN).map((candidate) => (
          <li key={candidate.host} className="rounded-md border bg-background p-3">
            <CandidateDetail candidate={candidate} />
          </li>
        ))}
        <li>
          <More total={candidates.length - SHOWN} />
        </li>
      </ul>
    );
  }
  if (addresses.length) {
    return (
      <div className="mt-4 space-y-3 text-sm">
        <p className="text-secondary">{t("exposure.unverifiedNote")}</p>
        <ul className="space-y-3">
          {addresses.slice(0, SHOWN).map((entry) => (
            <li key={entry.ip} className="space-y-1.5 rounded-md border bg-background p-3">
              <p>
                <MonoValue value={entry.ip} />{" "}
                <span className="text-secondary tabular-nums">
                  {t("exposure.cveCount", { total: formatNumber(entry.cve_count, language) })}
                </span>
              </p>
              <CveList cves={entry.cves} total={entry.cve_count} />
            </li>
          ))}
        </ul>
        <More total={addresses.length - SHOWN} />
      </div>
    );
  }
  return null;
}
