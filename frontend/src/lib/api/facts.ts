/**
 * Shapes of `InvestigationDetail.facts` (the collectors' normalised output).
 * Everything is optional: a failed collector leaves its section empty, and
 * `null` means "could not be determined", which is different from `false`.
 */
export type Tri = boolean | null | undefined;

export interface DomainFacts {
  registrable_domain?: string;
  source?: "rdap" | "whois" | null;
  found?: Tri;
  registrar?: string | null;
  registrar_iana_id?: string | null;
  created_at?: string | null;
  updated_at?: string | null;
  expires_at?: string | null;
  age_days?: number | null;
  days_until_expiry?: number | null;
  nameservers?: string[];
  statuses?: string[];
  registrant?: Partial<Record<"name" | "organization" | "email" | "country", string | null>>;
  delegation_signed?: Tri;
}

export interface DnsRecordSet {
  name: string;
  status: "ok" | "no_answer" | "nxdomain" | "error";
  values: string[];
  ttl: number | null;
}

export interface DnsFacts {
  exists?: Tri;
  resolves?: Tri;
  records?: Record<string, DnsRecordSet>;
  caa?: { present?: Tri; found_at?: string | null; records?: string[] };
  dnssec?: { enabled?: Tri; ds_present?: Tri; dnskey_present?: Tri };
}

export interface TaggedRecordFacts {
  present?: Tri;
  records?: string[];
  tags?: Record<string, string>;
}

export interface EmailFacts {
  spf?: {
    present?: Tri;
    record_count?: number | null;
    records?: string[];
    all?: string | null;
    lookup_count?: number | null;
    lookup_complete?: Tri;
    problems?: string[];
  };
  mx?: { present?: Tri; null_mx?: Tri; hosts?: string[] };
  dmarc?: {
    present?: Tri;
    valid?: Tri;
    records?: string[];
    found_at?: string | null;
    inherited?: boolean;
    policy?: string | null;
    sp?: string | null;
    pct?: number | null;
    rua?: string[];
    ruf?: string[];
  };
  dkim?: {
    found?: Tri;
    selectors?: { selector: string; record: string; revoked: boolean }[];
    checked?: string[];
    failed?: string[];
  };
  mta_sts?: TaggedRecordFacts;
  tls_rpt?: TaggedRecordFacts;
}

export interface SubdomainFacts {
  counts?: Partial<
    Record<"total" | "resolved" | "unresolved" | "wildcard" | "unknown" | "archive_only", number>
  >;
  /** Names dropped as noise; missing in older scans. */
  discarded?: { count?: number; names?: unknown[] };
  /** Number of names each source reported. */
  sources?: Record<string, number>;
  wildcard?: {
    enabled?: Tri;
    zones?: { zone: string; a?: string[]; aaaa?: string[]; cname?: string[] }[];
  };
}

/* Phase 3. Source of truth: `build_facts` / `host_record` in backend/app/collectors.
 * Titles, certificate fields, headers, cookie names and URLs come from the target:
 * show them as text only, never as links. */

export interface NameList<Entry> {
  count?: number;
  /** Capped at 100 by the API; the finding evidence has the full list. */
  names?: Entry[];
}

export interface TargetsFacts {
  counts?: Partial<
    Record<"eligible" | "selected" | "wildcard_skipped" | "over_limit" | "non_public", number>
  >;
  selected?: string[];
  wildcard_skipped?: string[];
  patterns?: { pattern: string; selected: number; total: number }[];
}

export type ProbeVerdict =
  "representative" | "default_response" | "separate_vhost" | "unjudged" | "not_contacted";

export interface WildcardProbeFacts {
  counts?: Partial<Record<ProbeVerdict, number>>;
  zones?: ({ zone: string; representative: string; stopped: boolean } & Partial<
    Record<Exclude<ProbeVerdict, "representative">, string[]>
  >)[];
}

export interface Certificate {
  subject?: string;
  subject_cn?: string | null;
  issuer?: string;
  issuer_cn?: string | null;
  issuer_org?: string | null;
  not_before?: string;
  not_after?: string;
  key_type?: string | null;
  key_bits?: number | null;
  signature_hash?: string | null;
  /** Object identifier. */
  signature_algorithm?: string;
  serial?: string;
  sha256?: string;
  sans?: string[] | null;
  san_count?: number | null;
}

export type TlsStatus = "ok" | "closed" | "unreachable" | "handshake_failed" | "blocked";

/** A reset connection was tried once more with a smaller ClientHello (classic groups only). */
export interface KeyExchangeRetry {
  /** The agreed group; the HTTP step cannot read it and says what it offered. */
  group?: string | null;
  offered_group?: string | null;
  protocol?: string | null;
  cipher?: string | null;
}

export interface TlsHost {
  host: string;
  status: TlsStatus;
  reason?: string;
  /** The handshake was cut off or timed out: not an answer the site would always give. */
  incomplete?: boolean;
  wildcard_default?: boolean;
  address?: string;
  protocol?: string;
  cipher?: string;
  group?: string | null;
  classic_retry?: boolean;
  /** From the TLS and web steps together (analyzers/https_offer.py). */
  tls_coverage?: "completed" | "not_offered" | "no_answer" | "failed";
  certificate?: Certificate;
  chain?: Certificate[];
  days_left?: number;
  expired?: boolean;
  expiring?: boolean;
  not_yet_valid?: boolean;
  self_signed?: boolean;
  trusted_chain?: Tri;
  hostname_match?: Tri;
  weak_keys?: { subject: string; key_bits: number }[];
  weak_signatures?: { subject: string; hash: string }[];
}

export interface TlsFacts {
  /** null: nothing could be examined, which is not the same as "no problems". */
  checked?: number | null;
  counts?: Partial<Record<TlsStatus, number>>;
  hosts?: TlsHost[];
  trust_store?: { name?: string; version?: string; roots?: number } | null;
}

export type WebStop =
  | "error"
  | "port_closed"
  | "no_answer"
  | "blocked"
  | "out_of_scope"
  | "redirect_limit"
  | "loop"
  | "budget";

export interface WebSide {
  status?: number | null;
  final_url?: string | null;
  redirects?: string[];
  stop?: WebStop | null;
  error?: string | null;
  external_redirect?: string | null;
  upgrades_to_https?: Tri;
}

export type WebCheck =
  | "no_https_redirect"
  | "missing_hsts"
  | "missing_csp"
  | "missing_frame_protection"
  | "missing_nosniff"
  | "missing_security_txt";

export interface Cookie {
  name: string;
  secure: boolean;
  http_only: boolean;
  same_site?: string | null;
}

export interface WebHost {
  host: string;
  reachable: boolean;
  ports_unavailable?: boolean;
  wildcard_default?: boolean;
  classic_retry?: KeyExchangeRetry;
  /** `refused` and `silent`: HTTP answers, port 443 offers no TLS. */
  https_offer?: "offered" | "refused" | "silent" | "unknown";
  status?: number | null;
  url?: string | null;
  title?: string | null;
  http?: WebSide;
  https?: WebSide;
  security_headers?: Record<string, string | null>;
  cookies?: Cookie[];
  version_headers?: Record<string, string>;
  security_txt?: { present: Tri; status?: number | null; url?: string };
  /** true: the problem is there; false: it is not; null: could not be judged. */
  checks?: Partial<Record<WebCheck, boolean | null>>;
}

export interface WebFacts {
  checked?: number | null;
  hosts?: WebHost[];
}

export interface Technology {
  name: string;
  category: string;
  sources: ("http" | "internetdb")[];
  /** Seen in the responses of these hosts. */
  hosts: { host: string; version: string | null; evidence: string }[];
  /** Listed by InternetDB for an IP address, which says nothing about one host name. */
  addresses: {
    ip: string;
    version: string | null;
    cpe: string;
    hosts: string[];
    host_count: number;
  }[];
}

export interface TechFacts {
  checked?: number | null;
  technologies?: Technology[];
}

interface AddressEntry {
  ip: string;
  /** At most 20 names; `host_count` has the total. */
  hosts: string[];
  host_count: number;
}

export type InternetDbError = "unreachable" | "bad_response" | "rate_limited" | "not_asked";

export interface InternetDbAddress extends AddressEntry {
  found: boolean;
  /** Missing in older scans, which listed answered addresses only. */
  status?: "ok" | "no_record" | "failed";
  /** Why a `failed` lookup has no answer. */
  error?: InternetDbError;
  ports?: number[];
  hostnames?: string[];
  tags?: string[];
  cpes?: string[];
  cves?: string[];
  cve_count?: number;
}

export interface InternetDbFacts {
  checked?: number | null;
  addresses?: InternetDbAddress[];
  risky_ports?: NameList<AddressEntry & { ports: { port: number; service: string }[] }>;
  eol?: NameList<AddressEntry & { cpes: string[] }>;
}

export interface AsnAddress extends AddressEntry {
  asn: number;
  prefix?: string | null;
  country?: string | null;
  organization?: string | null;
  provider?: string | null;
  provider_kind?: "cdn" | "cloud" | null;
}

export interface AsnFacts {
  checked?: number | null;
  addresses?: AsnAddress[];
}

export type TakeoverState = "claimable" | "dangling" | "fingerprint";

export interface TakeoverCandidate {
  host: string;
  state: TakeoverState;
  target: string;
  chain: string[];
  service: string | null;
  service_status: "vulnerable" | "edge_case" | "not_vulnerable" | null;
  /** "nxdomain", or the provider's "nothing here" text. */
  evidence: string;
}

export type TakeoverFacts = {
  checked?: number | null;
  third_party?: number;
} & Partial<Record<TakeoverState, NameList<TakeoverCandidate>>>;
