import { memo } from "react";
import { useTranslation } from "react-i18next";

import { Badge } from "@/components/shared/badges";
import { ClassicRetry } from "@/components/shared/ClassicRetry";
import { FactList, OptionalMono } from "@/components/shared/facts";
import { FoldedNames, WildcardDefaultBadge } from "@/components/shared/hosts";
import { MonoValue } from "@/components/shared/MonoValue";
import { useLanguage } from "@/i18n";
import type { TlsFacts, TlsHost } from "@/lib/api/facts";
import { formatDate, signatureName } from "@/lib/format";
import { TLS_PROBLEMS, tlsProblems, validityUsed } from "@/lib/phase3";
import { SEVERITY_BADGE, SEVERITY_COLOR } from "@/lib/severity";

function Validity({ host }: { host: TlsHost }) {
  const { t } = useTranslation();
  const language = useLanguage();
  const { not_before, not_after } = host.certificate ?? {};
  const days = host.days_left;
  const used = validityUsed(not_before, not_after, days);
  const color = host.expired
    ? SEVERITY_COLOR.high
    : host.expiring
      ? SEVERITY_COLOR.medium
      : "var(--color-chart)";
  // The words carry the state; the bar only repeats it.
  const text =
    days === undefined
      ? t("common.unknown")
      : host.expired
        ? t("ssl.expiredFor", { count: Math.abs(days) })
        : host.not_yet_valid
          ? t("ssl.notYetValid")
          : t("ssl.daysLeft", { count: days });
  return (
    <div className="space-y-1.5">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <p className="text-sm font-medium tabular-nums">{text}</p>
        <p className="text-xs text-subtle">{t("ssl.atScanTime")}</p>
      </div>
      <div className="h-1.5 overflow-hidden rounded-full bg-elevated" aria-hidden>
        <div
          className="h-full rounded-full"
          style={{ width: `${(used ?? 0) * 100}%`, background: color }}
        />
      </div>
      <div className="flex justify-between text-xs text-subtle tabular-nums">
        <span>{formatDate(not_before, language)}</span>
        <span>{formatDate(not_after, language)}</span>
      </div>
    </div>
  );
}

export const CertificateCard = memo(function CertificateCard({
  host,
  trustStore,
}: {
  host: TlsHost;
  trustStore: TlsFacts["trust_store"];
}) {
  const { t } = useTranslation();
  const certificate = host.certificate ?? {};
  const problems = tlsProblems(host);
  const sans = certificate.sans;
  const key = certificate.key_type
    ? [certificate.key_type, certificate.key_bits && t("ssl.bits", { total: certificate.key_bits })]
        .filter(Boolean)
        .join(" · ")
    : null;

  return (
    <article
      className="space-y-4 rounded-lg border bg-surface p-5"
      // Up to a hundred cards: the browser skips the ones off screen.
      style={{ contentVisibility: "auto", containIntrinsicSize: "auto 32rem" }}
      aria-label={host.host}
    >
      <header className="space-y-2">
        <h3 className="font-medium">
          <MonoValue value={host.host} />
        </h3>
        <ul className="flex flex-wrap gap-1.5" aria-label={t("table.status")}>
          {problems.map((problem) => (
            <li key={problem}>
              <Badge className={SEVERITY_BADGE[TLS_PROBLEMS[problem]]}>
                {t(`tlsProblem.${problem}`)}
              </Badge>
            </li>
          ))}
          {!problems.length && (
            <li>
              <Badge className="bg-emerald-500/12 text-emerald-400">{t("ssl.noProblem")}</Badge>
            </li>
          )}
          {host.trusted_chain === null && !host.self_signed && (
            <li>
              <Badge>{t("ssl.trustUnknown")}</Badge>
            </li>
          )}
          {host.wildcard_default && (
            <li>
              <WildcardDefaultBadge />
            </li>
          )}
        </ul>
      </header>
      {host.classic_retry && (
        <ClassicRetry retry={{ group: host.group, protocol: host.protocol, cipher: host.cipher }} />
      )}
      <Validity host={host} />
      <FactList
        items={[
          [
            t("ssl.issuer"),
            <OptionalMono
              key="issuer"
              value={certificate.issuer_cn ?? certificate.issuer ?? null}
            />,
          ],
          [t("ssl.subject"), <OptionalMono key="subject" value={certificate.subject_cn} />],
          [
            t("ssl.sans", { total: certificate.san_count ?? sans?.length ?? 0 }),
            sans?.length ? (
              <FoldedNames
                key="sans"
                names={sans}
                total={certificate.san_count ?? sans.length}
                limit={3}
              />
            ) : (
              <span key="sans" className="text-subtle">
                {sans === null ? t("ssl.sansUnreadable") : "—"}
              </span>
            ),
          ],
          [t("ssl.key"), <OptionalMono key="key" value={key} />],
          [t("ssl.signature"), <OptionalMono key="signature" value={signatureName(certificate)} />],
          [
            t("ssl.protocol"),
            <OptionalMono
              key="protocol"
              value={[host.protocol, host.cipher].filter(Boolean).join(" · ") || null}
            />,
          ],
          [t("ssl.group"), <OptionalMono key="group" value={host.group} />],
          [t("ssl.address"), <OptionalMono key="address" value={host.address} />],
          [
            t("ssl.trustStore"),
            <span key="trust" className="text-secondary">
              {trustStore?.version
                ? t("ssl.trustStoreValue", {
                    name: trustStore.name,
                    version: trustStore.version,
                  })
                : t("common.unknown")}
            </span>,
          ],
        ]}
      />
    </article>
  );
});
