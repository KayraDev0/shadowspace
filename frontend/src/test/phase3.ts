/** Phase 3 sample data for tests. Only example names and documentation addresses. */
import type { Finding, InvestigationDetail } from "@/lib/api/types";
import type { TlsHost, WebHost } from "@/lib/api/facts";

export const goodCertificate: TlsHost = {
  host: "www.example.com",
  status: "ok",
  protocol: "TLSv1.3",
  cipher: "TLS_AES_128_GCM_SHA256",
  address: "192.0.2.10",
  certificate: {
    subject_cn: "www.example.com",
    issuer_cn: "Example CA",
    not_before: "2026-10-01T00:00:00+00:00",
    not_after: "2027-01-01T00:00:00+00:00",
    key_type: "RSA",
    key_bits: 2048,
    signature_hash: "sha256",
    signature_algorithm: "1.2.840.113549.1.1.11",
    sha256: "ab".repeat(32),
    sans: ["www.example.com", "example.com", "a.example.com", "b.example.com"],
    san_count: 4,
  },
  chain: [],
  days_left: 34,
  expired: false,
  expiring: false,
  self_signed: false,
  trusted_chain: true,
  hostname_match: true,
  weak_keys: [],
  weak_signatures: [],
};

export const badCertificate: TlsHost = {
  ...goodCertificate,
  host: "old.example.com",
  protocol: "TLSv1",
  days_left: -3,
  expired: true,
  trusted_chain: false,
  hostname_match: false,
  weak_keys: [{ subject: "CN=old", key_bits: 1024 }],
  weak_signatures: [{ subject: "CN=old", hash: "sha1" }],
};

export const answeringHost: WebHost = {
  host: "www.example.com",
  reachable: true,
  ports_unavailable: false,
  status: 200,
  url: "https://www.example.com/",
  title: "Example <b>title</b>",
  http: { status: 200, redirects: ["https://www.example.com/"], upgrades_to_https: true },
  https: { status: 200, redirects: [] },
  security_headers: {
    "strict-transport-security": null,
    "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
    "x-frame-options": null,
    "x-content-type-options": null,
    "referrer-policy": "no-referrer",
    "permissions-policy": null,
  },
  cookies: [{ name: "sid", secure: true, http_only: false }],
  version_headers: { server: "Example/1.0" },
  security_txt: { present: null, status: 500 },
  checks: {
    no_https_redirect: false,
    missing_hsts: true,
    missing_csp: false,
    missing_frame_protection: false,
    missing_nosniff: true,
    missing_security_txt: null,
  },
};

export const silentHost: WebHost = {
  host: "silent.example.com",
  reachable: false,
  ports_unavailable: true,
  checks: {},
};

const takeoverCandidate = {
  host: "promo.example.com",
  state: "claimable" as const,
  target: "gone.example.net",
  chain: ["gone.example.net"],
  service: "Example Pages",
  service_status: "vulnerable" as const,
  evidence: "nxdomain",
};

export const phase3Facts: InvestigationDetail["facts"] = {
  targets: {
    counts: { eligible: 9, selected: 4, over_limit: 5, wildcard_skipped: 0, non_public: 0 },
    patterns: [{ pattern: "node#.example.com", selected: 44, total: 9844 }],
  },
  tls: {
    checked: 2,
    trust_store: { name: "certifi", version: "2026.1.1", roots: 100 },
    hosts: [
      goodCertificate,
      badCertificate,
      { host: "shut.example.com", status: "closed" },
      { host: "cut.example.com", status: "handshake_failed", incomplete: true },
    ],
  },
  web: { checked: 1, hosts: [answeringHost, silentHost] },
  tech: {
    checked: 2,
    technologies: [
      {
        name: "Example Server",
        category: "web_server",
        sources: ["http", "internetdb"],
        hosts: [{ host: "www.example.com", version: "1.0", evidence: "header:server" }],
        addresses: [
          {
            ip: "192.0.2.10",
            version: null,
            cpe: "cpe:/a:example:server",
            hosts: ["www.example.com"],
            host_count: 1,
          },
        ],
      },
    ],
  },
  internetdb: {
    checked: 1,
    addresses: [
      {
        ip: "192.0.2.10",
        hosts: ["www.example.com"],
        host_count: 1,
        found: true,
        ports: [443, 3306],
        tags: ["eol-product"],
        cves: ["CVE-2024-0001", "javascript:alert(1)"],
        cve_count: 2,
      },
      { ip: "192.0.2.20", hosts: ["old.example.com"], host_count: 1, found: false },
      {
        ip: "192.0.2.30",
        hosts: ["blocked.example.com"],
        host_count: 1,
        found: false,
        status: "failed",
        error: "unreachable",
      },
    ],
    risky_ports: { count: 1, names: [] },
    eol: {
      count: 1,
      names: [
        {
          ip: "192.0.2.10",
          hosts: ["www.example.com"],
          host_count: 1,
          cpes: ["cpe:/a:example:server"],
        },
      ],
    },
  },
  asn: {
    checked: 1,
    addresses: [
      {
        ip: "192.0.2.10",
        hosts: ["www.example.com"],
        host_count: 1,
        asn: 64500,
        organization: "Example Net",
        country: "ZZ",
        provider: "Example CDN",
        provider_kind: "cdn",
      },
    ],
  },
  takeover: {
    checked: 3,
    third_party: 1,
    claimable: { count: 1, names: [takeoverCandidate] },
  },
};

const base: Omit<Finding, "id" | "rule_id" | "category" | "severity" | "evidence"> = {
  asset_id: null,
  confidence: "medium",
  title_tr: "Başlık",
  title_en: "Title",
  explanation_tr: "Açıklama",
  explanation_en: "Explanation",
  remediation_tr: "Çözüm",
  remediation_en: "Fix",
  references: [],
};

export const takeoverFinding: Finding = {
  ...base,
  id: "55555555-5555-5555-5555-555555555555",
  rule_id: "TAKEOVER-001",
  category: "takeover",
  severity: "critical",
  evidence: { "takeover.claimable.names": [takeoverCandidate] },
};

export const cveFinding: Finding = {
  ...base,
  id: "66666666-6666-6666-6666-666666666666",
  rule_id: "EXPOSURE-002",
  category: "exposure",
  severity: "medium",
  evidence: {
    "internetdb.cves.names": [
      { ip: "192.0.2.10", hosts: [], host_count: 0, cve_count: 161, cves: ["CVE-2024-0001"] },
    ],
  },
};
