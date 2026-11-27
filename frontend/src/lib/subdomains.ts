import type { ProbeVerdict, TlsStatus } from "@/lib/api/facts";
import type { Asset, Finding } from "@/lib/api/types";
import { PROBE_VERDICTS, TLS_PROBLEMS, type TlsProblem } from "@/lib/phase3";
import { SEVERITIES } from "@/lib/severity";
import { strings } from "@/lib/utils";

/** `unknown`: a lookup failed (or never ran), so "unresolved" would not be a fact. */
export const SUBDOMAIN_STATUSES = ["resolved", "unresolved", "wildcard", "unknown"] as const;
export type SubdomainStatus = (typeof SUBDOMAIN_STATUSES)[number];

/** Highest first. `low`: only the web archive mentions the name and nothing confirms it. */
export const CONFIDENCES = ["high", "medium", "low"] as const;
export type NameConfidence = (typeof CONFIDENCES)[number];

const TLS_STATUSES = [
  "ok",
  "closed",
  "unreachable",
  "handshake_failed",
  "blocked",
] as const satisfies readonly TlsStatus[];

export const NOISE_REASONS = [
  "embedded_domain",
  "embedded_target",
  "encoding_leftover",
  "fragment",
  "typo",
] as const;
export type NoiseReason = (typeof NOISE_REASONS)[number];

/** Why a name was dropped or looks doubtful, and the real name it seems to come from. */
export interface Noise {
  reason: NoiseReason;
  related?: string;
}

export interface DiscardedName extends Noise {
  name: string;
}

export function toNoise(value: unknown): Noise | undefined {
  const raw = (value ?? {}) as { reason?: unknown; related?: unknown };
  const reason = NOISE_REASONS.find((item) => item === raw.reason);
  if (!reason) return undefined;
  return { reason, related: typeof raw.related === "string" ? raw.related : undefined };
}

export function toDiscarded(entries: unknown[]): DiscardedName[] {
  return entries.flatMap((entry) => {
    const noise = toNoise(entry);
    const name = (entry as { name?: unknown } | null)?.name;
    return noise && typeof name === "string" ? [{ ...noise, name }] : [];
  });
}

/** Translation key for a reason; some wordings need the related name. */
export function noiseKey({ reason, related }: Noise) {
  return related ? (`noiseReasonRelated.${reason}` as const) : (`noiseReason.${reason}` as const);
}

/** Archive-only names without confirmation, hidden unless asked for. */
export function isUnverified(row: SubdomainRow): boolean {
  return row.confidence === "low" || row.suspicious;
}

export interface SubdomainRow {
  name: string;
  status: SubdomainStatus;
  /** Missing in scans made before confidence was recorded. */
  confidence?: NameConfidence;
  /** Looks like noise (a typo, a cut-off or badly encoded link) rather than a real name. */
  suspicious: boolean;
  /** Why it is suspicious; missing in older scans. */
  suspicion?: Noise;
  a: string[];
  aaaa: string[];
  cname: string[];
  sources: string[];
  /** Missing: this name was not inspected. */
  http?: HttpSummary;
  tls?: TlsSummary;
  technologies: TechSummary[];
  probe?: ProbeVerdict;
  /** Most severe first. */
  findings: Finding[];
}

export interface HttpSummary {
  reachable: boolean;
  portsUnavailable: boolean;
  status: number | null;
  /** Text from the target: show it, never link or interpret it. */
  title: string | null;
}

export interface TlsSummary {
  status: TlsStatus;
  problems: TlsProblem[];
}

export interface TechSummary {
  name: string;
  version: string | null;
  /** `internetdb`: about the IP address, not about this name. */
  source: "http" | "internetdb";
}

const record = (value: unknown): Record<string, unknown> | undefined =>
  value && typeof value === "object" ? (value as Record<string, unknown>) : undefined;
const text = (value: unknown): string | null => (typeof value === "string" ? value : null);

function toHttp(value: unknown): HttpSummary | undefined {
  const raw = record(value);
  return (
    raw && {
      reachable: raw.reachable === true,
      portsUnavailable: raw.ports_unavailable === true,
      status: typeof raw.status === "number" ? raw.status : null,
      title: text(raw.title),
    }
  );
}

function toTls(value: unknown): TlsSummary | undefined {
  const raw = record(value);
  const status = TLS_STATUSES.find((item) => item === raw?.status);
  if (!raw || !status) return undefined;
  const problems = strings(raw.problems).filter((item): item is TlsProblem => item in TLS_PROBLEMS);
  return { status, problems };
}

/** One entry per name and source; several addresses may report the same product. */
function toTechnologies(value: unknown): TechSummary[] {
  const found = new Map<string, TechSummary>();
  for (const raw of Array.isArray(value) ? value.map(record) : []) {
    const name = text(raw?.name);
    if (!raw || !name) continue;
    const source = raw.source === "internetdb" ? "internetdb" : "http";
    const version = text(raw.version);
    found.set(`${source}:${name}:${version}`, { name, version, source });
  }
  return [...found.values()];
}

/** Which findings mention each name, based on their `subdomain.*.names` evidence. */
export function findingsByName(findings: Finding[]): Map<string, Finding[]> {
  const byName = new Map<string, Finding[]>();
  const ordered = [...findings].sort(
    (a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity),
  );
  for (const finding of ordered) {
    for (const [key, value] of Object.entries(finding.evidence)) {
      if (!/^subdomain\.\w+\.names$/.test(key) || !Array.isArray(value)) continue;
      for (const entry of value as unknown[]) {
        const name = typeof entry === "string" ? entry : (entry as { name?: unknown } | null)?.name;
        if (typeof name !== "string") continue;
        const list = byName.get(name);
        if (list) list.push(finding);
        else byName.set(name, [finding]);
      }
    }
  }
  return byName;
}

export function toRows(assets: Asset[], findings: Finding[]): SubdomainRow[] {
  const byName = findingsByName(findings);
  const rows = assets.map((asset): SubdomainRow => {
    const attributes = (asset.attributes ?? {}) as Record<string, unknown>;
    const status = SUBDOMAIN_STATUSES.find((value) => value === attributes.status);
    return {
      name: asset.value,
      status: attributes.dns_error ? "unknown" : (status ?? "unknown"),
      confidence: CONFIDENCES.find((value) => value === attributes.confidence),
      suspicious: attributes.suspicious === true,
      suspicion: toNoise(attributes.suspicion),
      a: strings(attributes.a),
      aaaa: strings(attributes.aaaa),
      cname: strings(attributes.cname_chain),
      sources: strings(attributes.sources),
      http: toHttp(attributes.http),
      tls: toTls(attributes.tls),
      technologies: toTechnologies(attributes.technologies),
      probe: PROBE_VERDICTS.find((value) => value === record(attributes.wildcard_probe)?.verdict),
      findings: byName.get(asset.value) ?? [],
    };
  });
  // The default order; the sort is stable, so names stay alphabetical within a group.
  return rows.sort((a, b) => defaultRank(a) - defaultRank(b));
}

/** Resolving names first, unconfirmed archive-only names last. */
function defaultRank(row: SubdomainRow): number {
  if (row.status === "resolved") return 0;
  return row.confidence === "low" ? 2 : 1;
}

/** Sort key: higher confidence is larger. */
export function confidenceWeight(row: SubdomainRow): number {
  return row.confidence ? CONFIDENCES.length - CONFIDENCES.indexOf(row.confidence) : 0;
}

export function filterRows(
  rows: SubdomainRow[],
  {
    status,
    source,
    confidence,
    unverified = false,
  }: { status?: string; source?: string; confidence?: string; unverified?: boolean },
): SubdomainRow[] {
  return rows.filter(
    (row) =>
      (unverified || !isUnverified(row)) &&
      (!status || row.status === status) &&
      (!source || row.sources.includes(source)) &&
      (!confidence || row.confidence === confidence),
  );
}

/** Sort key: the most severe finding first, then the number of findings. */
export function findingWeight(row: SubdomainRow): number {
  const [worst] = row.findings;
  if (!worst) return 0;
  return (SEVERITIES.length - SEVERITIES.indexOf(worst.severity)) * 1000 + row.findings.length;
}
