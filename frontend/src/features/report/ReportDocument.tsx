/**
 * The printable report, rendered purely from the API's `ReportOut`. The page supplies the
 * language (through its own i18n instance) and the graph image; everything here is static
 * markup, so it renders on the server in tests and prints the same as it shows.
 */
import { ArrowRight } from "lucide-react";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";

import { DemoBadge, GradeBadge, SeverityBadge, StatusBadge } from "@/components/shared/badges";
import type { Language } from "@/i18n";
import type { CategoryGrade, Report, ReportFinding, SourceRow, Tier2Audit } from "@/lib/api/types";
import { formatDate, formatDateTime, formatDuration, formatNumber, shortId } from "@/lib/format";
import { SEVERITIES, totalFindings } from "@/lib/severity";
import { cn } from "@/lib/utils";

import { AttributeChangeRow, ChangeMarker, NoteBadge } from "../changes/markers";

/**
 * The API already strips these; dropping them again here keeps the report safe even if a
 * future rule puts raw responses or cookies into its evidence.
 */
const SENSITIVE_KEY =
  /(^|[._-])(response|body|html|content|raw|headers?|cookies?|set-cookie)($|[._-])/i;

export const safeEvidence = (finding: ReportFinding) =>
  finding.evidence.filter((item) => !SENSITIVE_KEY.test(item.key));

const AFFECTED_SHOWN = 12;
const UNDECIDED = new Set(["failed", "partial", "skipped", "absent"]);

function Section({
  id,
  number,
  title,
  children,
}: {
  id: string;
  number: number;
  title: string;
  children: ReactNode;
}) {
  return (
    <section aria-labelledby={id} className="space-y-4 pt-10 print:pt-6">
      <h2 id={id} className="flex items-baseline gap-3 border-b pb-2 text-lg font-semibold">
        <span className="font-mono text-sm text-secondary tabular-nums">{number}</span>
        {title}
      </h2>
      {children}
    </section>
  );
}

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid grid-cols-[11rem_1fr] gap-3 py-1.5 text-sm">
      <dt className="text-secondary">{label}</dt>
      <dd className="min-w-0 break-words">{children}</dd>
    </div>
  );
}

function Table({ head, children }: { head: string[]; children: ReactNode }) {
  return (
    <table className="w-full border-collapse text-left text-xs">
      <thead>
        <tr className="border-b text-secondary">
          {head.map((cell) => (
            <th key={cell} scope="col" className="py-1.5 pr-3 font-medium">
              {cell}
            </th>
          ))}
        </tr>
      </thead>
      <tbody className="[&_td]:py-1.5 [&_td]:pr-3 [&_td]:align-top [&_tr]:border-b [&_tr]:break-inside-avoid">
        {children}
      </tbody>
    </table>
  );
}

const Mono = ({ children }: { children: ReactNode }) => (
  <span className="font-mono break-all">{children}</span>
);

function Cover({ report, lang }: { report: Report; lang: Language }) {
  const { t } = useTranslation();
  const { investigation: scan, finding_counts: counts } = report;
  const total = totalFindings(counts);
  // The executive summary opens with a one-sentence overview of the whole scan.
  const overview = (
    lang === "en" ? report.executive.sentences_en : report.executive.sentences_tr
  )[0];
  return (
    <header className="space-y-7 print:break-after-page">
      <div className="space-y-2">
        <p className="text-sm font-medium tracking-wide text-primary uppercase">
          ShadowSpace · {t("report.kicker")}
        </p>
        <h1 className="font-mono text-3xl font-semibold tracking-tight break-all">{scan.domain}</h1>
        {scan.is_demo && (
          <p className="flex flex-wrap items-center gap-2 rounded-lg border border-dashed p-3 text-sm">
            <DemoBadge />
            <span className="text-secondary">{t("demo.report")}</span>
          </p>
        )}
      </div>
      <dl className="divide-y border-y">
        <Fact label={t("report.cover.scannedAt")}>{formatDateTime(scan.created_at, lang)}</Fact>
        <Fact label={t("report.cover.finishedAt")}>{formatDateTime(scan.finished_at, lang)}</Fact>
        <Fact label={t("report.cover.generatedAt")}>
          {formatDateTime(report.generated_at, lang)}
        </Fact>
        <Fact label={t("report.cover.version")}>
          <Mono>{report.version}</Mono>
        </Fact>
        <Fact label={t("report.cover.scanId")}>
          <Mono>{scan.id}</Mono>
        </Fact>
        <Fact label={t("report.cover.status")}>
          <span className="flex flex-wrap items-center gap-1.5">
            <StatusBadge status={scan.status} />
            {total === 0 ? (
              <span className="text-secondary">{t("report.cover.noFindings")}</span>
            ) : (
              <>
                <span>{t("report.cover.findings", { total: formatNumber(total, lang) })}</span>
                {SEVERITIES.filter((severity) => counts[severity]).map((severity) => (
                  <SeverityBadge key={severity} severity={severity} count={counts[severity]} />
                ))}
              </>
            )}
          </span>
        </Fact>
        <Fact label={t("report.cover.tier")}>
          {t(`report.tier.${report.scope.allowed_tier}` as never, {
            defaultValue: `Tier ${report.scope.allowed_tier}`,
          })}
        </Fact>
        <Fact label={t("report.cover.limits")}>
          <span className="flex flex-wrap gap-x-4 gap-y-1 font-mono text-xs">
            {report.scope.limits.map((limit) => (
              <span key={limit.setting}>
                {limit.setting}={limit.value ?? t("report.cover.unset")}
              </span>
            ))}
          </span>
        </Fact>
      </dl>
      {overview && (
        <p className="border-l-2 !border-l-primary pl-4 text-[15px] leading-relaxed">{overview}</p>
      )}
      <section aria-labelledby="report-cover-grades" className="space-y-3">
        <h2 id="report-cover-grades" className="text-sm font-medium text-secondary">
          {t("report.section.grades")}
        </h2>
        <ul className="grid grid-cols-2 gap-2.5 sm:grid-cols-4 print:grid-cols-4">
          {report.grades.map((grade) => (
            <li key={grade.category} className="flex items-center gap-3 rounded-lg border p-3">
              <GradeBadge grade={grade.grade} className="size-9 text-lg" />
              <span className="min-w-0 text-sm leading-tight">
                {t(`category.${grade.category}` as never)}
              </span>
            </li>
          ))}
        </ul>
      </section>
    </header>
  );
}

function GradeList({ grades }: { grades: CategoryGrade[] }) {
  const { t } = useTranslation();
  return (
    <ul className="grid gap-3 sm:grid-cols-2 print:grid-cols-2">
      {grades.map((grade) => (
        <li key={grade.category} className="flex items-center gap-3 break-inside-avoid">
          <GradeBadge grade={grade.grade} className="size-9 text-lg" />
          <div className="min-w-0">
            <p className="text-sm font-medium">{t(`category.${grade.category}` as never)}</p>
            <p className="text-xs text-secondary">
              {t(`grade.${grade.reason}` as never, {
                severity: grade.worst_severity ? t(`severity.${grade.worst_severity}`) : "",
                rules: grade.rule_ids.join(", "),
              })}
            </p>
          </div>
        </li>
      ))}
    </ul>
  );
}

function Executive({ report, lang }: { report: Report; lang: Language }) {
  const { t } = useTranslation();
  const sentences = lang === "en" ? report.executive.sentences_en : report.executive.sentences_tr;
  const top = report.executive.top_rule_ids
    .map((id) => report.findings.find((finding) => finding.rule_id === id))
    .filter((finding): finding is ReportFinding => Boolean(finding))
    .slice(0, 3);
  return (
    <>
      <div className="space-y-2 text-[15px] leading-relaxed">
        {sentences.map((sentence) => (
          <p key={sentence}>{sentence}</p>
        ))}
      </div>
      {top.length > 0 && (
        <div className="space-y-2">
          <h3 className="text-sm font-medium">{t("report.section.topIssues")}</h3>
          <ol className="space-y-2">
            {top.map((finding, index) => (
              <li
                key={finding.rule_id}
                className="flex items-start gap-3 rounded-lg border p-3 break-inside-avoid"
              >
                <span className="font-mono text-sm text-secondary">{index + 1}</span>
                <SeverityBadge severity={finding.severity} />
                <span className="text-sm">
                  {lang === "en" ? finding.title_en : finding.title_tr}
                </span>
              </li>
            ))}
          </ol>
        </div>
      )}
      <div className="space-y-3">
        <h3 className="text-sm font-medium">{t("report.section.grades")}</h3>
        <GradeList grades={report.grades} />
      </div>
    </>
  );
}

function Changes({ report, lang }: { report: Report; lang: Language }) {
  const { t } = useTranslation();
  const changes = report.changes;
  if (!changes) return null;
  const tierChanged = changes.base.allowed_tier !== report.scope.allowed_tier;
  return (
    <>
      <p className="flex flex-wrap items-center gap-2 text-sm text-secondary">
        {t("report.changes.since", {
          base: formatDateTime(changes.base.created_at, lang),
          baseId: shortId(changes.base.id),
        })}
        <ArrowRight className="size-3.5" aria-hidden />
        {formatDateTime(report.investigation.created_at, lang)}
      </p>
      <p className="text-[15px]">
        {lang === "en" ? changes.summary.text_en : changes.summary.text_tr}
      </p>
      {(changes.scope_differs || !changes.method_known || tierChanged) && (
        <div className="space-y-1 rounded-lg border bg-elevated p-3 text-xs text-secondary break-inside-avoid">
          {tierChanged && (
            <p>
              <span className="font-medium text-foreground">
                {t("changes.scope.tierTitle")} ·{" "}
                {t("changes.scope.tierValue", {
                  before: changes.base.allowed_tier,
                  after: report.scope.allowed_tier,
                })}
              </span>{" "}
              {t("changes.scope.tier")}
            </p>
          )}
          {changes.scope_differs && <p>{t("report.changes.scopeDiffers")}</p>}
          {!changes.method_known && <p>{t("changes.method.unknown")}</p>}
        </div>
      )}
      {changes.findings.length + changes.assets.length === 0 ? (
        <p className="text-sm text-secondary">{t("report.changes.none")}</p>
      ) : (
        <ul className="divide-y rounded-lg border">
          {changes.findings.map((item) => (
            <li
              key={`${item.rule_id}:${item.change}`}
              className="flex flex-wrap items-center gap-2 px-3 py-2 text-sm break-inside-avoid"
            >
              <ChangeMarker change={item.change} comparable={item.comparable} />
              <SeverityBadge severity={item.severity} />
              <span className="min-w-0 flex-1">
                {lang === "en" ? item.title_en : item.title_tr}
              </span>
              {item.note && <NoteBadge note={item.note} />}
            </li>
          ))}
          {changes.assets.map((item) => (
            <li
              key={`${item.type}:${item.value}`}
              className="space-y-1 px-3 py-2 break-inside-avoid"
            >
              <div className="flex flex-wrap items-center gap-2 text-sm">
                <ChangeMarker change={item.change} comparable={item.comparable} />
                <span
                  className={cn(
                    "font-mono text-[13px] break-all",
                    item.change === "gone" && "text-secondary line-through",
                  )}
                >
                  {item.value}
                </span>
              </div>
              {item.changes && item.changes.length > 0 && (
                <dl className="space-y-1 pl-2 text-xs">
                  {item.changes.map((change) => (
                    <AttributeChangeRow key={change.field} change={change} />
                  ))}
                </dl>
              )}
            </li>
          ))}
        </ul>
      )}
      <p className="text-xs text-secondary">{t("report.changes.more")}</p>
    </>
  );
}

function FindingCard({ finding, lang }: { finding: ReportFinding; lang: Language }) {
  const { t } = useTranslation();
  const en = lang === "en";
  const evidence = safeEvidence(finding);
  const extra = finding.affected.length - AFFECTED_SHOWN;
  return (
    <article className="space-y-3 rounded-lg border p-4 break-inside-avoid">
      <header className="space-y-1.5">
        <div className="flex flex-wrap items-center gap-2 text-xs text-secondary">
          <SeverityBadge severity={finding.severity} />
          <span>{t(`confidence.${finding.confidence}`)}</span>
          <span>·</span>
          <span>
            {t(`category.${finding.category}` as never, { defaultValue: finding.category })}
          </span>
          <span>·</span>
          <Mono>{finding.rule_id}</Mono>
        </div>
        <h3 className="font-medium">{en ? finding.title_en : finding.title_tr}</h3>
      </header>
      <div className="space-y-1">
        <h4 className="text-xs font-medium text-secondary">
          {t("report.finding.affected", { total: formatNumber(finding.affected.length, lang) })}
        </h4>
        <p className="flex flex-wrap gap-x-3 gap-y-0.5 font-mono text-xs">
          {finding.affected.slice(0, AFFECTED_SHOWN).map((asset) => (
            <span key={`${asset.type}:${asset.value}`} className="break-all">
              {asset.value}
            </span>
          ))}
          {extra > 0 && (
            <span className="font-sans text-secondary">
              {t("report.finding.moreAffected", { total: formatNumber(extra, lang) })}
            </span>
          )}
        </p>
        {finding.matched_by_name && (
          <p className="text-xs text-secondary">{t("report.finding.matchedByName")}</p>
        )}
      </div>
      <div className="grid gap-3 text-sm sm:grid-cols-2 print:grid-cols-2">
        <div className="space-y-1">
          <h4 className="text-xs font-medium text-secondary">{t("report.finding.why")}</h4>
          <p className="leading-relaxed">
            {en ? finding.why_it_matters_en : finding.why_it_matters_tr}
          </p>
        </div>
        <div className="space-y-1">
          <h4 className="text-xs font-medium text-secondary">{t("report.finding.how")}</h4>
          <p className="leading-relaxed">{en ? finding.remediation_en : finding.remediation_tr}</p>
        </div>
      </div>
      {evidence.length > 0 && (
        <div className="space-y-1">
          <h4 className="text-xs font-medium text-secondary">{t("report.finding.evidence")}</h4>
          <dl className="space-y-0.5 rounded-md bg-elevated px-3 py-2 font-mono text-[11px]">
            {evidence.map((item) => (
              <div key={item.key} className="grid grid-cols-[minmax(8rem,auto)_1fr] gap-3">
                <dt className="text-secondary">{item.key}</dt>
                <dd className="break-all">{item.value}</dd>
              </div>
            ))}
          </dl>
        </div>
      )}
      {finding.references.length > 0 && (
        <div className="space-y-1">
          <h4 className="text-xs font-medium text-secondary">{t("report.finding.references")}</h4>
          <ul className="space-y-0.5 font-mono text-[11px] break-all">
            {finding.references.map((url) => (
              <li key={url}>
                <a href={url} className="hover:text-primary">
                  {url}
                </a>
              </li>
            ))}
          </ul>
        </div>
      )}
    </article>
  );
}

function Appendix({ report, lang }: { report: Report; lang: Language }) {
  const { t } = useTranslation();
  const a = report.appendix;
  const col = (key: string) => t(`report.appendix.column.${key}` as never);
  const empty = <p className="text-xs text-secondary">{t("report.appendix.empty")}</p>;
  const yesNo = (value: boolean | null | undefined) =>
    value === null || value === undefined
      ? t("common.unknown")
      : value
        ? t("common.present")
        : t("common.absent");
  const list = (values: string[]) => (values.length ? values.join(", ") : t("common.absent"));

  return (
    <div className="space-y-6">
      <div className="space-y-2">
        <h3 className="text-sm font-medium">{t("report.appendix.subdomains")}</h3>
        {a.subdomains.length ? (
          <Table head={[col("name"), col("status"), col("addresses"), col("http")]}>
            {a.subdomains.map((row) => (
              <tr key={row.name}>
                <td>
                  <Mono>{row.name}</Mono>
                </td>
                <td>
                  {row.status
                    ? t(`subdomainStatus.${row.status}` as never, { defaultValue: row.status })
                    : "—"}
                </td>
                <td>
                  <Mono>{row.addresses.join(", ") || "—"}</Mono>
                </td>
                <td className="tabular-nums">{row.http_status ?? "—"}</td>
              </tr>
            ))}
          </Table>
        ) : (
          empty
        )}
        {a.subdomains_truncated && (
          <p className="text-xs text-secondary">
            {t("report.appendix.truncated", {
              shown: formatNumber(a.subdomains.length, lang),
              total: formatNumber(a.subdomains_total, lang),
            })}
          </p>
        )}
        {a.subdomains_low_confidence > 0 && (
          <p className="text-xs text-secondary">
            {t("report.appendix.lowConfidence", {
              total: formatNumber(a.subdomains_low_confidence, lang),
            })}
          </p>
        )}
      </div>

      <div className="space-y-2">
        <h3 className="text-sm font-medium">{t("report.appendix.certificates")}</h3>
        {a.certificates.length ? (
          <Table head={[col("subject"), col("issuer"), col("expires"), col("hosts")]}>
            {a.certificates.map((row) => (
              <tr key={row.sha256}>
                <td>
                  <Mono>{row.subject_cn ?? "—"}</Mono>
                  <span className="block font-mono text-[10px] break-all text-secondary">
                    {row.sha256}
                  </span>
                </td>
                <td>{row.issuer ?? "—"}</td>
                <td className="whitespace-nowrap">{formatDate(row.not_after, lang)}</td>
                <td>
                  <Mono>{row.hosts.join(", ")}</Mono>
                </td>
              </tr>
            ))}
          </Table>
        ) : (
          empty
        )}
      </div>

      <div className="space-y-2">
        <h3 className="text-sm font-medium">{t("report.appendix.ports")}</h3>
        {a.ports.length ? (
          <Table head={[col("ip"), col("ports"), col("cves"), col("hosts")]}>
            {a.ports.map((row) => (
              <tr key={row.ip}>
                <td>
                  <Mono>{row.ip}</Mono>
                </td>
                <td>
                  <Mono>{row.ports.join(", ") || "—"}</Mono>
                </td>
                <td className="tabular-nums">{row.cve_count}</td>
                <td>
                  <Mono>{row.hosts.join(", ") || "—"}</Mono>
                </td>
              </tr>
            ))}
          </Table>
        ) : (
          empty
        )}
      </div>

      <div className="space-y-2">
        <h3 className="text-sm font-medium">{t("report.appendix.technologies")}</h3>
        {a.technologies.length ? (
          <Table head={[col("technology"), col("version"), col("hosts")]}>
            {a.technologies.map((row) => (
              <tr key={`${row.name}:${row.version ?? ""}`}>
                <td>
                  {row.name}
                  {row.category && (
                    <span className="block text-[10px] text-secondary">
                      {t(`techCategory.${row.category}` as never, { defaultValue: row.category })}
                    </span>
                  )}
                </td>
                <td>
                  <Mono>{row.version ?? "—"}</Mono>
                </td>
                <td>
                  <Mono>{row.hosts.join(", ") || "—"}</Mono>
                </td>
              </tr>
            ))}
          </Table>
        ) : (
          empty
        )}
      </div>

      <div className="space-y-2 break-inside-avoid">
        <h3 className="text-sm font-medium">{t("report.appendix.email")}</h3>
        {a.email ? (
          <Table head={[col("record"), col("value")]}>
            <tr>
              <td>{t("report.appendix.mx")}</td>
              <td>
                <Mono>{list(a.email.mx)}</Mono>
              </td>
            </tr>
            {a.email.null_mx && (
              <tr>
                <td>{t("report.appendix.nullMx")}</td>
                <td>{yesNo(a.email.null_mx)}</td>
              </tr>
            )}
            <tr>
              <td>{t("report.appendix.spf")}</td>
              <td>
                <Mono>{list(a.email.spf)}</Mono>
              </td>
            </tr>
            <tr>
              <td>{t("report.appendix.dmarc")}</td>
              <td>
                <Mono>{list(a.email.dmarc)}</Mono>
              </td>
            </tr>
            <tr>
              <td>{t("report.appendix.dmarcPolicy")}</td>
              <td>
                <Mono>{a.email.dmarc_policy ?? "—"}</Mono>
              </td>
            </tr>
            <tr>
              <td>{t("report.appendix.dkim")}</td>
              <td>
                <Mono>{list(a.email.dkim_selectors)}</Mono>
                {!a.email.dkim_selectors.length && a.email.dkim_checked > 0 && (
                  <span className="block text-[10px] text-secondary">
                    {t("report.appendix.dkimChecked", { total: a.email.dkim_checked })}
                  </span>
                )}
              </td>
            </tr>
            <tr>
              <td>{t("report.appendix.mtaSts")}</td>
              <td>{yesNo(a.email.mta_sts)}</td>
            </tr>
            <tr>
              <td>{t("report.appendix.tlsRpt")}</td>
              <td>{yesNo(a.email.tls_rpt)}</td>
            </tr>
          </Table>
        ) : (
          empty
        )}
      </div>
    </div>
  );
}

/** Who verified the domain, when consent was given, and what the active methods did. */
function Tier2Details({ audit, lang }: { audit: Tier2Audit; lang: Language }) {
  const { t } = useTranslation();
  const none = t("report.methodology.tier2.none");
  const queries = audit.queries;
  const count = (key: string) => {
    const value = queries[key];
    return typeof value === "number" ? formatNumber(value, lang) : none;
  };
  const wordlist = queries.wordlist as { name?: string; labels?: number } | undefined;
  const limit = queries.limit_reached;
  const method = (name: string) => t(`collectors.${name}` as never, { defaultValue: name });
  const row = (label: string, value: ReactNode) => (
    <div className="contents">
      <dt className="text-secondary">{label}</dt>
      <dd className="min-w-0">{value}</dd>
    </div>
  );
  const key = (name: string) => t(`report.methodology.tier2.${name}` as never);
  // Ran without a verification (TIER2_REQUIRE_VERIFICATION=false).
  const unverified = queries.verified === false;
  return (
    <div className="space-y-2 break-inside-avoid">
      <h3 className="text-sm font-medium">{key("title")}</h3>
      <dl className="grid gap-x-6 gap-y-1.5 rounded-lg border p-3 text-xs sm:grid-cols-[12rem_1fr]">
        {row(key("outcome"), t(`tier2Scan.outcome.${audit.outcome}`))}
        {row(
          key("domain"),
          unverified ? (
            key("notVerified")
          ) : (
            <span className="font-mono">{audit.verified_domain ?? audit.domain}</span>
          ),
        )}
        {row(key("verifiedAt"), formatDateTime(audit.verified_at, lang))}
        {row(
          key("verifiedBy"),
          audit.verified_by ? <span className="font-mono">{audit.verified_by}</span> : none,
        )}
        {row(key("consentAt"), formatDateTime(audit.consent_at, lang))}
        {row(
          key("recheck"),
          audit.recheck_ok === null
            ? key(unverified ? "skipped" : "none")
            : key(audit.recheck_ok ? "recheckOk" : "recheckFailed"),
        )}
        {row(key("methods"), audit.methods.length ? audit.methods.map(method).join(", ") : none)}
        {row(
          key("queries"),
          <span className="tabular-nums">
            {t("report.methodology.tier2.queriesTotal", { total: count("total") })}
            {" · "}
            {[
              ["dns_bruteforce", "bruteforce"],
              ["permutation", "permutation"],
              ["axfr", "axfr"],
            ]
              .map(([name, field]) => `${t(`sources.${name}` as never)} ${count(field ?? "")}`)
              .join(" · ")}
            {typeof limit === "string" && (
              <>
                {" · "}
                {t("report.methodology.tier2.limitReached", {
                  limit: t(`tier2Scan.limitReached.${limit}` as never, { defaultValue: limit }),
                })}
              </>
            )}
          </span>,
        )}
        {row(
          key("duration"),
          audit.duration_ms === null ? none : formatDuration(audit.duration_ms / 1000, t),
        )}
        {wordlist?.name &&
          row(
            key("wordlist"),
            <span className="font-mono">
              {t("report.methodology.tier2.wordlistValue", {
                name: wordlist.name,
                labels: formatNumber(wordlist.labels ?? 0, lang),
              })}
            </span>,
          )}
        {row(
          key("limits"),
          <span className="flex flex-wrap gap-x-4 gap-y-1 font-mono">
            {Object.entries(audit.limits).map(([name, value]) => (
              <span key={name}>
                {name.toUpperCase()}={String(value)}
              </span>
            ))}
          </span>,
        )}
      </dl>
    </div>
  );
}

function Methodology({
  sources,
  tier2,
  lang,
}: {
  sources: SourceRow[];
  tier2: Tier2Audit | null | undefined;
  lang: Language;
}) {
  const { t } = useTranslation();
  const col = (key: string) => t(`report.methodology.column.${key}` as never);
  const undecided = sources.filter((source) => UNDECIDED.has(source.state));
  const name = (collector: string) =>
    t(`collectors.${collector}` as never, { defaultValue: collector });
  return (
    <div className="space-y-5 text-sm">
      <div className="space-y-2 leading-relaxed">
        <p>{t("report.methodology.intro")}</p>
        <p>{t("report.methodology.passive")}</p>
        <p>{t("report.methodology.light")}</p>
        {tier2 && <p>{t("report.methodology.active")}</p>}
        <p>{t("report.methodology.excluded")}</p>
      </div>
      {tier2 && <Tier2Details audit={tier2} lang={lang} />}
      <div className="space-y-2">
        <h3 className="text-sm font-medium">{t("report.methodology.sources")}</h3>
        <Table head={[col("source"), col("tier"), col("state"), col("about")]}>
          {sources.map((source) => (
            <tr key={source.collector}>
              <td className="whitespace-nowrap">{name(source.collector)}</td>
              <td className="tabular-nums">{source.tier ?? "—"}</td>
              <td className="whitespace-nowrap">
                {t(`changes.sourceState.${source.state}`)}
                {(source.warnings?.length ?? 0) > 0 && (
                  <span className="block text-[10px] text-secondary">
                    {t("report.methodology.warnings", { total: source.warnings?.length ?? 0 })}
                  </span>
                )}
              </td>
              <td className="text-secondary">
                {t(`report.source.${source.collector}` as never, { defaultValue: "" })}
              </td>
            </tr>
          ))}
        </Table>
      </div>
      <div className="space-y-1 break-inside-avoid">
        <h3 className="text-sm font-medium">{t("report.methodology.undecided")}</h3>
        {undecided.length ? (
          <>
            <ul className="list-inside list-disc">
              {undecided.map((source) => (
                <li key={source.collector}>
                  {name(source.collector)}: {t(`changes.sourceState.${source.state}`)}
                </li>
              ))}
            </ul>
            <p className="text-xs text-secondary">{t("report.methodology.undecidedNote")}</p>
          </>
        ) : (
          <p className="text-secondary">{t("report.methodology.undecidedNone")}</p>
        )}
      </div>
      <div className="space-y-1 rounded-lg border p-3 break-inside-avoid">
        <h3 className="text-sm font-medium">{t("report.methodology.legalTitle")}</h3>
        <p className="text-xs leading-relaxed text-secondary">{t("report.methodology.legal")}</p>
      </div>
    </div>
  );
}

export function ReportDocument({
  report,
  lang,
  graph,
}: {
  report: Report;
  lang: Language;
  /** The relation graph image, drawn in the browser (absent in tests). */
  graph?: ReactNode;
}) {
  const { t } = useTranslation();
  const findings = [...report.findings].sort(
    (a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity),
  );
  let number = 0;
  const next = () => (number += 1);
  return (
    <article lang={lang} className="mx-auto max-w-[52rem] px-6 py-10 print:max-w-none print:p-0">
      <Cover report={report} lang={lang} />
      <Section id="report-executive" number={next()} title={t("report.section.executive")}>
        <Executive report={report} lang={lang} />
      </Section>
      {report.changes && (
        <Section id="report-changes" number={next()} title={t("report.section.changes")}>
          <Changes report={report} lang={lang} />
        </Section>
      )}
      {graph && (
        <Section id="report-graph" number={next()} title={t("report.section.graph")}>
          {graph}
        </Section>
      )}
      <Section id="report-findings" number={next()} title={t("report.section.findings")}>
        {findings.length ? (
          <div className="space-y-4">
            {findings.map((finding) => (
              <FindingCard key={finding.rule_id} finding={finding} lang={lang} />
            ))}
          </div>
        ) : (
          <p className="text-sm text-secondary">{t("report.finding.none")}</p>
        )}
      </Section>
      <Section id="report-appendix" number={next()} title={t("report.section.appendix")}>
        <Appendix report={report} lang={lang} />
      </Section>
      <Section id="report-methodology" number={next()} title={t("report.section.methodology")}>
        <Methodology sources={report.sources} tier2={report.scope.tier2} lang={lang} />
      </Section>
      <footer className="mt-10 border-t pt-3 text-xs text-secondary">
        {t("report.footer", {
          domain: report.investigation.domain,
          version: report.version,
          date: formatDateTime(report.generated_at, lang),
        })}
      </footer>
    </article>
  );
}
