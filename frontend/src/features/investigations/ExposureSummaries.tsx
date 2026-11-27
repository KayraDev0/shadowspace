import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import { investigationPath } from "@/app/nav";
import { useCurrentInvestigation } from "@/features/investigations/context";
import { useLanguage } from "@/i18n";
import { formatNumber } from "@/lib/format";
import {
  internetDbFailure,
  isTlsProblemHost,
  takeoverCount,
  tlsSettled,
  webSummary,
} from "@/lib/phase3";

function Summary({
  to,
  title,
  lines,
}: {
  to: string;
  title: string;
  /** null: nothing could be examined. */
  lines: string[] | null;
}) {
  const { t } = useTranslation();
  const [first, ...rest] = lines ?? [t("grade.notEvaluated")];
  return (
    <Link
      to={to}
      className="rounded-lg border bg-surface p-5 hover:border-border-hover focus-visible:outline-2 focus-visible:outline-ring"
    >
      <h3 className="text-sm font-medium text-secondary">{title}</h3>
      <p className={lines ? "mt-2 font-medium" : "mt-2 text-secondary"}>{first}</p>
      {rest.map((line) => (
        <p key={line} className="mt-1 text-sm text-secondary">
          {line}
        </p>
      ))}
    </Link>
  );
}

export function ExposureSummaries() {
  const { t } = useTranslation();
  const language = useLanguage();
  const { investigation, tls, web, internetdb, asn, takeover } = useCurrentInvestigation();
  const number = (value: number) => formatNumber(value, language);
  const path = (section: string) => investigationPath(investigation.id, section);
  // Scans made before these checks have nothing to summarise.
  if (!tls.hosts && !web.hosts && !asn.addresses && !takeover.third_party) return null;

  const tlsHosts = tls.hosts ?? [];
  const certificates = tlsHosts.filter((host) => host.status === "ok");
  const matrix = webSummary(web.hosts ?? []);
  const webLine = (name: "https_redirect" | "hsts" | "csp") => {
    const { passing, judged } = matrix.find((item) => item.column === name) ?? {
      passing: 0,
      judged: 0,
    };
    return judged
      ? t(`webSummaryText.${name}`, { passing: number(passing), judged: number(judged) })
      : null;
  };
  const unusedTls = investigation.grades.find(
    (grade) => grade.category === "tls" && grade.reason === "tls_not_used",
  );
  const noCname = investigation.grades.some((grade) => grade.reason === "no_cname");
  const settled = tlsSettled(tls.hosts ?? []);
  const failure = internetDbFailure(internetdb);
  const addresses = new Set(
    [...(asn.addresses ?? []), ...(internetdb.addresses ?? [])].map((item) => item.ip),
  );

  return (
    <section className="space-y-3">
      <h2 className="font-medium">{t("overview.surface")}</h2>
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-4">
        <Summary
          to={path("ssl")}
          title={t("category.tls")}
          lines={
            unusedTls
              ? [
                  t("grade.tlsNotUsed"),
                  ...(unusedTls.incomplete
                    ? [
                        t("grade.verifiedOn", {
                          verified: number(settled.verified),
                          total: number(settled.total),
                        }),
                      ]
                    : []),
                ]
              : certificates.length
                ? [
                    t("overview.tlsProblems", {
                      total: number(certificates.filter(isTlsProblemHost).length),
                    }),
                    t("overview.tlsExamined", {
                      examined: number(certificates.length),
                      total: number(tlsHosts.length),
                    }),
                  ]
                : null
          }
        />
        <Summary
          to={path("web")}
          title={t("category.web")}
          lines={
            web.checked
              ? (["https_redirect", "hsts", "csp"] as const).flatMap((name) => webLine(name) ?? [])
              : null
          }
        />
        <Summary
          to={path("exposure")}
          title={t("nav.exposure")}
          lines={
            addresses.size
              ? [
                  t("overview.addresses", { total: number(addresses.size) }),
                  ...(internetdb.checked
                    ? [
                        t("overview.riskyPorts", {
                          total: number(internetdb.risky_ports?.count ?? 0),
                        }),
                        t("overview.cveAddresses", {
                          total: number(
                            internetdb.addresses?.filter((a) => a.cve_count).length ?? 0,
                          ),
                        }),
                      ]
                    : [
                        failure
                          ? t(`internetDbError.${failure.reason}`)
                          : // Only a recorded answer says so; older scans did not keep failed lookups.
                            t(
                              internetdb.addresses?.length
                                ? "overview.noInternetDbRecord"
                                : "overview.noInternetDb",
                            ),
                      ]),
                ]
              : null
          }
        />
        <Summary
          to={`${path("findings")}?category=takeover`}
          title={t("category.takeover")}
          lines={
            takeover.checked
              ? [
                  takeoverCount(takeover)
                    ? t("takeover.alertTitle", { count: takeoverCount(takeover) })
                    : t(noCname ? "grade.noCname" : "overview.noCandidate"),
                  t("overview.takeoverChecked", { total: number(takeover.checked) }),
                ]
              : null
          }
        />
      </div>
    </section>
  );
}
