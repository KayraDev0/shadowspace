/** Pure helpers for the TLS, web, technology, exposure and takeover views. */
import type {
  AsnAddress,
  AsnFacts,
  InternetDbAddress,
  InternetDbError,
  InternetDbFacts,
  KeyExchangeRetry,
  ProbeVerdict,
  TakeoverCandidate,
  TakeoverFacts,
  TakeoverState,
  Technology,
  TlsHost,
  WebHost,
} from "@/lib/api/facts";
import type { Asset, CollectorState, Severity } from "@/lib/api/types";
import { parseMessage } from "@/lib/messages";
import { strings } from "@/lib/utils";

/* TLS */

/** In the order the badges are shown; the severity is that of the matching rule. */
export const TLS_PROBLEMS = {
  expired: "high",
  expiring: "medium",
  self_signed: "medium",
  hostname_mismatch: "medium",
  untrusted_root: "medium",
  weak_signature: "medium",
  weak_key: "medium",
  legacy_protocol: "medium",
} as const satisfies Record<string, Severity>;

export type TlsProblem = keyof typeof TLS_PROBLEMS;

/** The same conditions as `problems()` in tls_collector.py. */
export function tlsProblems(host: TlsHost): TlsProblem[] {
  if (host.status !== "ok") return [];
  const found: Record<TlsProblem, boolean> = {
    expired: host.expired === true,
    expiring: host.expiring === true,
    self_signed: host.self_signed === true,
    hostname_mismatch: host.hostname_match === false,
    // A self-signed certificate is untrusted by definition and reported as such only.
    untrusted_root: !host.self_signed && host.trusted_chain === false,
    weak_signature: Boolean(host.weak_signatures?.length),
    weak_key: Boolean(host.weak_keys?.length),
    legacy_protocol: host.protocol === "TLSv1" || host.protocol === "TLSv1.1",
  };
  return (Object.keys(TLS_PROBLEMS) as TlsProblem[]).filter((key) => found[key]);
}

/** A host that only repeats its wildcard's default answer is not a problem of its own. */
export const isTlsProblemHost = (host: TlsHost): boolean =>
  !host.wildcard_default && tlsProblems(host).length > 0;

export type TlsState = ReturnType<typeof tlsState>;

/** "No certificate to show" states. None of them is an error. */
export function tlsState(host: TlsHost) {
  if (host.tls_coverage === "not_offered") return "not_offered";
  if (host.status === "handshake_failed") {
    return host.incomplete ? "undecided" : "handshake_failed";
  }
  return host.status;
}

/**
 * On how many judged hosts it was settled whether TLS is used: a handshake completed, or
 * none is offered. Wildcard default answers are not judged.
 */
export function tlsSettled(hosts: TlsHost[]): { verified: number; total: number } {
  const judged = hosts.filter((host) => !host.wildcard_default);
  const verified = judged.filter(
    (host) => host.tls_coverage === "completed" || host.tls_coverage === "not_offered",
  );
  return { verified: verified.length, total: judged.length };
}

/** Share of the validity period already used, from 0 to 1; null when the dates are unusable. */
export function validityUsed(
  notBefore: string | undefined,
  notAfter: string | undefined,
  daysLeft: number | undefined,
): number | null {
  const total = (Date.parse(notAfter ?? "") - Date.parse(notBefore ?? "")) / 86_400_000;
  if (!(total > 0) || daysLeft === undefined) return null;
  return Math.min(1, Math.max(0, 1 - daysLeft / total));
}

/* Web header matrix */

export const WEB_COLUMNS = [
  "https_redirect",
  "hsts",
  "csp",
  "frame",
  "nosniff",
  "referrer",
  "permissions",
  "cookies",
  "security_txt",
] as const;
export type WebColumn = (typeof WEB_COLUMNS)[number];

/** `pass: null`: could not be judged, so neither good nor bad. */
export interface WebCell {
  pass: boolean | null;
  value?: string;
  note?: "no_answer" | "not_judged" | "no_cookies" | "meta_policy" | "no_https";
}

/** HTTP answers and port 443 offers no TLS: a finding of its own. */
export const offersNoHttps = (host: WebHost): boolean =>
  host.https_offer === "refused" || host.https_offer === "silent";

const header = (host: WebHost, name: string) => host.security_headers?.[name] ?? undefined;

export function webCell(host: WebHost, column: WebColumn): WebCell {
  if (!host.reachable) return { pass: null, note: "no_answer" };
  if (offersNoHttps(host)) {
    // There is nothing to redirect to; HSTS and security.txt only exist over HTTPS.
    if (column === "https_redirect") return { pass: false, note: "no_https" };
    if (column === "hsts" || column === "security_txt") return { pass: null, note: "no_https" };
  }
  const checks = host.checks ?? {};
  /** Checks name the problem, so the cell is their opposite. */
  const judged = (missing: boolean | null | undefined, value?: string): WebCell =>
    missing === null || missing === undefined
      ? { pass: null, value, note: "not_judged" }
      : { pass: !missing, value };
  /** No rule judges these two: absence only counts on a page that could be examined. */
  const optional = (name: string): WebCell => {
    const value = header(host, name);
    if (value) return { pass: true, value };
    return judged(typeof checks.missing_nosniff === "boolean" ? true : null);
  };
  switch (column) {
    case "https_redirect":
      return judged(
        checks.no_https_redirect,
        host.http?.redirects?.join(" → ") || host.http?.final_url || undefined,
      );
    case "hsts":
      return judged(checks.missing_hsts, header(host, "strict-transport-security"));
    case "csp": {
      const cell = judged(checks.missing_csp, header(host, "content-security-policy"));
      return cell.pass && !cell.value ? { ...cell, note: "meta_policy" } : cell;
    }
    case "frame": {
      const policy = header(host, "content-security-policy");
      const framing = policy?.split(";").find((part) => /^\s*frame-ancestors\s/i.test(part));
      return judged(
        checks.missing_frame_protection,
        [header(host, "x-frame-options"), framing?.trim()].filter(Boolean).join(" · ") || undefined,
      );
    }
    case "nosniff":
      return judged(checks.missing_nosniff, header(host, "x-content-type-options"));
    case "referrer":
      return optional("referrer-policy");
    case "permissions":
      return optional("permissions-policy");
    case "cookies": {
      const cookies = host.cookies ?? [];
      if (!cookies.length) return { pass: null, note: "no_cookies" };
      const weak = cookies.filter((cookie) => !(cookie.secure && cookie.http_only));
      return {
        pass: weak.length === 0,
        value: (weak.length ? weak : cookies).map((cookie) => cookie.name).join(", "),
      };
    }
    case "security_txt": {
      const status = host.security_txt?.status;
      return judged(checks.missing_security_txt, status ? `HTTP ${status}` : undefined);
    }
  }
}

/** Per column: hosts that pass, out of those that could be judged. */
export function webSummary(hosts: WebHost[]) {
  const judged = hosts.filter((host) => !host.wildcard_default);
  return WEB_COLUMNS.map((column) => {
    const cells = judged.map((host) => webCell(host, column)).filter((cell) => cell.pass !== null);
    return { column, passing: cells.filter((cell) => cell.pass).length, judged: cells.length };
  });
}

/* Technologies */

export function groupTechnologies(technologies: Technology[]): [string, Technology[]][] {
  const groups = new Map<string, Technology[]>();
  for (const item of technologies) {
    const list = groups.get(item.category);
    if (list) list.push(item);
    else groups.set(item.category, [item]);
  }
  const rank = (category: string) => {
    const index = (TECH_CATEGORIES as readonly string[]).indexOf(category);
    return index === -1 ? TECH_CATEGORIES.length : index;
  };
  return [...groups].sort(([a], [b]) => rank(a) - rank(b));
}

/** Display order. Every category of backend/app/rules/{tech,cpe} needs to be listed here. */
export const TECH_CATEGORIES = [
  "web_server",
  "language",
  "framework",
  "developer_tool",
  "cms",
  "ecommerce",
  "static_site_generator",
  "js_library",
  "ui",
  "library",
  "cdn",
  "cache",
  "security",
  "platform",
  "analytics",
  "operating_system",
  "other",
] as const;
export type TechCategory = (typeof TECH_CATEGORIES)[number];

export const techCategory = (value: string): TechCategory =>
  TECH_CATEGORIES.find((item) => item === value) ?? "other";

/* Exposure */

export interface ExposureAddress {
  ip: string;
  hosts: string[];
  host_count: number;
  asn?: AsnAddress;
  /** Missing: InternetDB was not asked (IPv6) or the lookup did not succeed. */
  internetdb?: InternetDbAddress;
}

/**
 * One entry per address from either source, plus the addresses only the asset list knows:
 * when both lookups failed for an address, it must still be listed.
 */
export function exposureAddresses(
  asn: AsnFacts,
  internetdb: InternetDbFacts,
  others: { ip: string; hosts: string[] }[] = [],
): ExposureAddress[] {
  const found = new Map<string, ExposureAddress>();
  const entry = (record: { ip: string; hosts: string[]; host_count: number }) => {
    let item = found.get(record.ip);
    if (!item) {
      item = { ip: record.ip, hosts: record.hosts, host_count: record.host_count };
      found.set(record.ip, item);
    }
    return item;
  };
  for (const record of internetdb.addresses ?? []) entry(record).internetdb = record;
  for (const record of asn.addresses ?? []) entry(record).asn = record;
  for (const { ip, hosts } of others) entry({ ip, hosts, host_count: hosts.length });
  const riskiness = (item: ExposureAddress) =>
    (item.internetdb?.cve_count ? 1 : 0) +
    (item.internetdb?.ports?.some((port) => port in RISKY_PORTS) ? 2 : 0);
  return [...found.values()].sort(
    (a, b) => riskiness(b) - riskiness(a) || b.host_count - a.host_count,
  );
}

/** Address -> names, for the contacted-eligible names in the subdomain assets. */
export function addressesOfNames(assets: Asset[]): { ip: string; hosts: string[] }[] {
  const found = new Map<string, string[]>();
  for (const asset of assets) {
    const attributes = (asset.attributes ?? {}) as Record<string, unknown>;
    // Only eligible names have `contact`; private addresses are never listed.
    if (!attributes.contact || attributes.contact === "non_public") continue;
    for (const ip of [...strings(attributes.a), ...strings(attributes.aaaa)]) {
      const names = found.get(ip);
      if (names) names.push(asset.value);
      else found.set(ip, [asset.value]);
    }
  }
  return [...found].map(([ip, hosts]) => ({ ip, hosts }));
}

/** The order says which reason to explain when addresses failed in different ways. */
const INTERNETDB_ERRORS = [
  "unreachable",
  "rate_limited",
  "bad_response",
  "not_asked",
] as const satisfies readonly InternetDbError[];

/** Why lookups failed, if any did. "No record" is an answer, not a failure. */
export function internetDbFailure(
  facts: InternetDbFacts,
): { reason: InternetDbError; failed: number; total: number } | undefined {
  const records = facts.addresses ?? [];
  const failed = records.filter((record) => record.status === "failed");
  const reason = INTERNETDB_ERRORS.find((item) => failed.some((record) => record.error === item));
  return reason && { reason, failed: failed.length, total: records.length };
}

/** Same list as RISKY_PORTS in internetdb_collector.py. */
export const RISKY_PORTS: Record<number, string> = {
  23: "Telnet",
  3306: "MySQL",
  3389: "RDP",
  5432: "PostgreSQL",
  5900: "VNC",
  6379: "Redis",
  9200: "Elasticsearch",
  27017: "MongoDB",
};

const CVE_ID = /^CVE-\d{4}-\d{4,}$/;

/** A link only for a well-formed identifier: the value comes from a third party. */
export const nvdUrl = (cve: string): string | null =>
  CVE_ID.test(cve) ? `https://nvd.nist.gov/vuln/detail/${cve}` : null;

/* Takeover */

/** Most serious first. */
export const TAKEOVER_STATES: Record<TakeoverState, Severity> = {
  claimable: "critical",
  dangling: "high",
  fingerprint: "medium",
};

export const takeoverCandidates = (facts: TakeoverFacts): TakeoverCandidate[] =>
  (Object.keys(TAKEOVER_STATES) as TakeoverState[]).flatMap((state) => facts[state]?.names ?? []);

export const takeoverCount = (facts: TakeoverFacts): number =>
  (Object.keys(TAKEOVER_STATES) as TakeoverState[]).reduce(
    (sum, state) => sum + (facts[state]?.count ?? 0),
    0,
  );

export function isTakeoverCandidate(value: unknown): value is TakeoverCandidate {
  const entry = value as Partial<TakeoverCandidate> | null;
  return (
    typeof entry?.host === "string" &&
    Array.isArray(entry.chain) &&
    typeof entry.state === "string" &&
    entry.state in TAKEOVER_STATES
  );
}

/** Evidence a finding card renders itself, so the raw panel does not repeat it. */
export const isHighlightedEvidence = (key: string): boolean =>
  key === "internetdb.cves.names" || /^takeover\.\w+\.names$/.test(key);

/* Scan coverage */

export const PROBE_VERDICTS = [
  "representative",
  "default_response",
  "separate_vhost",
  "unjudged",
  "not_contacted",
] as const satisfies readonly ProbeVerdict[];

/** `wowmoarhost#.example.com` -> `wowmoarhost#` */
export const shortPattern = (pattern: string, apex: string): string =>
  pattern.endsWith(`.${apex}`) ? pattern.slice(0, -apex.length - 1) : pattern;

/** Names cut off at the limit, and the steps a time limit cut short, from the warnings. */
export function scanLimits(collectors: Pick<CollectorState, "name" | "warnings">[]) {
  let dropped = 0;
  const partial: { collector: string; checked: number; total: number }[] = [];
  for (const { name, warnings } of collectors) {
    for (const raw of warnings ?? []) {
      const { code, params } = parseMessage(raw);
      if (code === "subdomain_limit") dropped = Math.max(dropped, Number(params.dropped) || 0);
      if (code === "contact_incomplete") {
        const checked = Number(params.checked) || 0;
        partial.push({ collector: name, checked, total: Number(params.total) || 0 });
      }
    }
  }
  return { dropped, partial };
}

/** Evidence entries that were only reached by the retry with the smaller ClientHello. */
export function retriedEvidence(
  evidence: Record<string, unknown>,
): { host: string; retry: KeyExchangeRetry }[] {
  const found = new Map<string, KeyExchangeRetry>();
  for (const [key, value] of Object.entries(evidence)) {
    if (!/^(tls|web)\.\w+\.names$/.test(key) || !Array.isArray(value)) continue;
    for (const raw of value as unknown[]) {
      const entry = raw as { host?: unknown; classic_key_exchange_retry?: KeyExchangeRetry } | null;
      const retry = entry?.classic_key_exchange_retry;
      if (typeof entry?.host === "string" && retry) found.set(entry.host, retry);
    }
  }
  return [...found].map(([host, retry]) => ({ host, retry }));
}
