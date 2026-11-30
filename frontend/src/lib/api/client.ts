import type {
  Asset,
  AssetList,
  DiffMode,
  DiffOut,
  DomainErrorCode,
  DomainHistory,
  FindingList,
  Graph,
  InvestigationDetail,
  InvestigationList,
  InvestigationSummary,
  Report,
  Severity,
  Tier2Eligibility,
  Verification,
  VerificationCreated,
  VerificationList,
} from "./types";

export type DiffErrorCode =
  | "no_previous_scan"
  | "base_not_found"
  | "base_is_same_scan"
  | "base_other_domain"
  | "investigation_not_finished"
  | "base_not_finished";

/** Why a Tier 2 scan may not start (403) or is refused (409). */
export type Tier2ErrorCode =
  | "tier2_consent_required"
  | "tier2_not_verified"
  | "tier2_expired"
  | "tier2_pending"
  | "tier2_revoked"
  | "tier2_already_running";

export type VerificationErrorCode =
  | "verification_not_found"
  | "verification_verified"
  | "verification_expired"
  | "verification_revoked";

export type ApiErrorCode =
  | DomainErrorCode
  | DiffErrorCode
  | Tier2ErrorCode
  | VerificationErrorCode
  | "not_running"
  | "investigation_running"
  | "queue_unavailable";

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code?: ApiErrorCode,
  ) {
    super(`API request failed with status ${status}`);
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`/api${path}`, init);
  if (!response.ok) {
    const body: unknown = await response.json().catch(() => null);
    const detail = (body as { detail?: { code?: ApiErrorCode } | string } | null)?.detail;
    // Validation errors carry `{code}`; the diff endpoint sends the code as a plain string.
    const code = typeof detail === "string" ? (detail as ApiErrorCode) : detail?.code;
    throw new ApiError(response.status, code);
  }
  if (response.status === 204) return undefined as T;
  return (await response.json()) as T;
}

export interface FindingFilters {
  severity?: Severity;
  category?: string;
  limit?: number;
}

/** The largest page the API serves, and how many pages are fetched at once. */
const PAGE_SIZE = 500;
const PARALLEL_PAGES = 4;

async function listAllAssets(id: string, type: string): Promise<Asset[]> {
  const page = (offset: number) =>
    request<AssetList>(
      `/investigations/${encodeURIComponent(id)}/assets?type=${type}&limit=${PAGE_SIZE}&offset=${offset}`,
    );
  const first = await page(0);
  const items = [...first.items];
  for (let offset = PAGE_SIZE; offset < first.total; offset += PAGE_SIZE * PARALLEL_PAGES) {
    const offsets = Array.from({ length: PARALLEL_PAGES }, (_, i) => offset + i * PAGE_SIZE);
    const pages = await Promise.all(offsets.filter((value) => value < first.total).map(page));
    items.push(...pages.flatMap((next) => next.items));
  }
  return items;
}

export interface GraphParams {
  /** Include names only the archive knows (`min_confidence=low`). */
  archive?: boolean;
  withFindings?: boolean;
  /** Group keys drawn member by member. */
  expand?: string[];
  /** Also group names resolving to the same addresses (off by default). */
  groupIp?: boolean;
  /** Mark nodes new or changed since the previous scan, with counts inside groups. */
  changes?: boolean;
}

export interface DiffParams {
  /** Investigation to compare against; the previous finished scan when left out. */
  base?: string;
  mode?: DiffMode;
  /** Also compare names only the archive knows. */
  lowConfidence?: boolean;
}

export interface CreateInvestigation {
  domain: string;
  /** Tier 2 also needs a verified domain and the user's consent; the API checks both again. */
  tier?: 1 | 2;
  consent?: boolean;
}

const json = (body: unknown): RequestInit => ({
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify(body),
});

const domainPath = (domain: string) => `/verifications/${encodeURIComponent(domain)}`;

export const api = {
  getDiff: (id: string, { base, mode, lowConfidence }: DiffParams) => {
    const query = new URLSearchParams();
    if (base) query.set("base", base);
    if (mode && mode !== "current_rules") query.set("mode", mode);
    if (lowConfidence) query.set("include_low_confidence", "true");
    return request<DiffOut>(`/investigations/${encodeURIComponent(id)}/diff?${query}`);
  },
  getHistory: (domain: string, limit = 100) =>
    request<DomainHistory>(`/domains/${encodeURIComponent(domain)}/history?limit=${limit}`),
  getReport: (id: string) => request<Report>(`/investigations/${encodeURIComponent(id)}/report`),
  getGraph: (id: string, { archive, withFindings, expand = [], groupIp, changes }: GraphParams) => {
    const query = new URLSearchParams();
    if (changes) query.set("changes", "true");
    if (groupIp) {
      query.append("group", "auto");
      query.append("group", "ip");
    }
    if (archive) query.set("min_confidence", "low");
    if (withFindings) query.set("with_findings", "true");
    for (const key of expand) query.append("expand", key);
    return request<Graph>(`/investigations/${encodeURIComponent(id)}/graph?${query}`);
  },
  listSubdomains: (id: string) => listAllAssets(id, "subdomain"),
  createInvestigation: ({ domain, tier = 1, consent = false }: CreateInvestigation) =>
    request<InvestigationSummary>(
      "/investigations",
      json({ domain, allowed_tier: tier, tier2_consent: tier === 2 && consent }),
    ),
  stopInvestigation: (id: string) =>
    request<{ status: string }>(`/investigations/${encodeURIComponent(id)}/stop`, {
      method: "POST",
    }),
  deleteInvestigation: (id: string) =>
    request<void>(`/investigations/${encodeURIComponent(id)}`, { method: "DELETE" }),
  listVerifications: () => request<VerificationList>("/verifications"),
  createVerification: (domain: string) =>
    request<VerificationCreated>("/verifications", json({ domain })),
  verifyDomain: (domain: string) =>
    request<Verification>(`${domainPath(domain)}/verify`, { method: "POST" }),
  revokeVerification: (domain: string) =>
    request<Verification>(`${domainPath(domain)}/revoke`, { method: "POST" }),
  getEligibility: (domain: string) =>
    request<Tier2Eligibility>(`/verifications/eligibility?domain=${encodeURIComponent(domain)}`),
  listInvestigations: (limit: number, offset: number) =>
    request<InvestigationList>(`/investigations?limit=${limit}&offset=${offset}`),
  getInvestigation: (id: string) =>
    request<InvestigationDetail>(`/investigations/${encodeURIComponent(id)}`),
  listFindings: (id: string, { severity, category, limit = 500 }: FindingFilters) => {
    const query = new URLSearchParams({ limit: String(limit) });
    if (severity) query.set("severity", severity);
    if (category) query.set("category", category);
    return request<FindingList>(`/investigations/${encodeURIComponent(id)}/findings?${query}`);
  },
};
