/** Tier 2 screens: verification list, tier choice, scan banner and outcome notes. */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { ComponentType } from "react";
import { renderToString } from "react-dom/server";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { describe, expect, it } from "vitest";

import { SourceBadge } from "@/components/shared/badges";
import { FindingCard } from "@/components/shared/FindingCard";
import InvestigationLayout from "@/features/investigations/InvestigationLayout";
import NewPage from "@/features/investigations/NewPage";
import VerificationsPage from "@/features/verification/VerificationsPage";
import i18n from "@/i18n";
import { tr } from "@/i18n/tr";
import { ApiError } from "@/lib/api/client";
import { createErrorMessage } from "@/lib/api/errors";
import type {
  InvestigationDetail,
  Tier2Audit,
  Tier2Eligibility,
  Verification,
} from "@/lib/api/types";

const ID = "11111111-1111-1111-1111-111111111111";

const audit: Tier2Audit = {
  domain: "example.com",
  verified_domain: "example.com",
  verified_at: "2026-11-28T09:00:00Z",
  verified_by: "ns1.example.net",
  consent_at: "2026-11-30T10:00:00Z",
  recheck_at: "2026-11-30T10:00:01Z",
  recheck_ok: true,
  recheck_error: null,
  outcome: "completed",
  methods: ["dns_bruteforce", "permutation", "axfr"],
  queries: { bruteforce: 900, permutation: 300, axfr: 2, total: 1202, limit_reached: "time" },
  limits: { tier2_dns_qps: 20, tier2_max_queries: 5000 },
  duration_ms: 65_000,
  stopped: false,
  finalized_at: "2026-11-30T10:01:06Z",
};

const scan = (over: Partial<InvestigationDetail>): InvestigationDetail =>
  ({
    id: ID,
    domain: "example.com",
    registrable_domain: "example.com",
    allowed_tier: 2,
    status: "done",
    progress: 100,
    created_at: "2026-11-30T10:00:00Z",
    finished_at: "2026-11-30T10:01:06Z",
    collectors: [],
    grades: [],
    severity_counts: { info: 0, low: 0, medium: 0, high: 0, critical: 0 },
    changed_limits: [],
    tier2: audit,
    ...over,
  }) as InvestigationDetail;

const verification = (over: Partial<Verification>): Verification => ({
  id: "v1",
  domain: "example.com",
  method: "dns_txt",
  status: "verified",
  record_name: "_shadowspace-challenge.example.com",
  created_at: "2026-11-28T08:00:00Z",
  verified_at: "2026-11-28T09:00:00Z",
  expires_at: "2099-12-28T09:00:00Z",
  last_checked_at: "2026-11-28T09:00:00Z",
  last_error: null,
  verified_by: "ns1.example.net",
  ...over,
});

const eligibility = (over: Partial<Tier2Eligibility>): Tier2Eligibility => ({
  domain: "example.com",
  eligible: false,
  reason: "tier2_not_verified",
  verification: null,
  estimate: null,
  busy: false,
  verification_required: true,
  verified: false,
  ...over,
});

function render(
  Page: ComponentType,
  path: string,
  url: string,
  seed: (client: QueryClient) => void,
): string {
  const client = new QueryClient();
  seed(client);
  return renderToString(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[url]}>
        <Routes>
          <Route path={path} element={<Page />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

const layout = (data: InvestigationDetail) =>
  render(InvestigationLayout, "/investigations/:id", `/investigations/${ID}`, (client) =>
    client.setQueryData(["investigation", ID], data),
  );

const RAW_KEY = new RegExp(`>(${Object.keys(tr).join("|")})\\.\\w+`);
const text = (html: string) => html.replace(/<!-- -->/g, "");
const tier2Radio = (html: string) => /<input[^>]*value="2"[^>]*>/.exec(html)?.[0] ?? "";

describe.each(["tr", "en"])("tier 2 screens in %s", (language) => {
  it("shows the active scan band and the stop button while a Tier 2 scan runs", async () => {
    await i18n.changeLanguage(language);
    const html = layout(scan({ status: "running", progress: 30, finished_at: null }));
    expect(html).toContain(i18n.t("tier2Scan.banner"));
    expect(html).toContain(i18n.t("tier2Scan.stop"));
    expect(html).not.toMatch(RAW_KEY);
    const tier1 = layout(scan({ status: "running", tier2: null, allowed_tier: 1 }));
    expect(tier1).not.toContain(i18n.t("tier2Scan.banner"));
    expect(tier1).toContain(i18n.t("tier2Scan.stop"));
  });

  it("turns the band into a warning as soon as Tier 2 is denied, while the scan runs", async () => {
    await i18n.changeLanguage(language);
    const html = text(
      layout(
        scan({
          status: "running",
          finished_at: null,
          tier2: {
            ...audit,
            outcome: "denied",
            recheck_error: "tier2_recheck_record_not_found",
          },
        }),
      ),
    );
    expect(html).toContain(i18n.t("tier2Scan.deniedLive"));
    expect(html).not.toContain(i18n.t("tier2Scan.bannerDetail", { domain: "example.com" }));
    expect(html).toContain(i18n.t("messages.tier2_recheck_record_not_found"));
    expect(html).toContain(i18n.t("tier2Scan.stop"));
  });

  it("marks demo scans in the title", async () => {
    await i18n.changeLanguage(language);
    expect(layout(scan({ is_demo: true }))).toContain(i18n.t("demo.badge"));
    expect(layout(scan({ is_demo: false }))).not.toContain(i18n.t("demo.badge"));
  });

  it("says a stopped scan has partial results", async () => {
    await i18n.changeLanguage(language);
    const html = layout(scan({ status: "stopped", tier2: { ...audit, outcome: "stopped" } }));
    expect(html).toContain(i18n.t("tier2Scan.stoppedTitle"));
    expect(html).toContain(i18n.t("tier2Scan.outcome.stopped"));
  });

  it("says when Tier 2 was refused at the start and the scan went on with Tier 1", async () => {
    await i18n.changeLanguage(language);
    const html = layout(
      scan({
        tier2: {
          ...audit,
          outcome: "denied",
          recheck_ok: false,
          recheck_error: "record_not_found",
        },
      }),
    );
    expect(text(html)).toContain(i18n.t("tier2Scan.deniedTitle"));
    expect(text(html)).toContain(i18n.t("messages.tier2_recheck_record_not_found"));
    expect(html).toContain("/settings/domains?domain=example.com");
  });

  it("sums up a finished Tier 2 scan", async () => {
    await i18n.changeLanguage(language);
    const html = text(layout(scan({})));
    expect(html).toContain(i18n.t("tier2Scan.limitReached.time"));
    expect(html).toMatch(/1[.,]?202/);
  });

  it("lists verifications with readable states and errors", async () => {
    await i18n.changeLanguage(language);
    const html = text(
      render(VerificationsPage, "/settings/domains", "/settings/domains", (client) =>
        client.setQueryData(["verifications"], {
          items: [
            verification({}),
            verification({
              id: "v2",
              domain: "shop.example.com",
              status: "pending",
              verified_at: null,
              verified_by: null,
              last_error: "record_not_found",
            }),
            verification({ id: "v3", domain: "old.example.com", status: "revoked" }),
          ],
        }),
      ),
    );
    for (const status of ["verified", "failed", "revoked"]) {
      expect(html).toContain(i18n.t(`verification.status.${status}`));
    }
    expect(html).toContain(i18n.t("verification.lastErrors.record_not_found"));
    expect(html).toContain("ns1.example.net");
    expect(html).toContain("/new?domain=example.com&amp;tier=2");
    expect(html).not.toMatch(RAW_KEY);
  });

  it("locks Tier 2 on an unverified domain and links to the verification page", async () => {
    await i18n.changeLanguage(language);
    const html = text(
      render(NewPage, "/new", "/new?domain=example.com&tier=2", (client) =>
        client.setQueryData(["eligibility", "example.com"], eligibility({})),
      ),
    );
    expect(html).toContain(
      i18n.t("new.lockedReason.tier2_not_verified", { domain: "example.com" }),
    );
    expect(html).toContain("/settings/domains?domain=example.com");
    expect(tier2Radio(html)).toContain("disabled");
    expect(html).not.toMatch(RAW_KEY);
  });

  it("offers Tier 2 on a verified domain", async () => {
    await i18n.changeLanguage(language);
    const html = render(NewPage, "/new", "/new?domain=example.com&tier=2", (client) =>
      client.setQueryData(
        ["eligibility", "example.com"],
        eligibility({
          eligible: true,
          reason: null,
          verification: verification({}),
          verified: true,
        }),
      ),
    );
    expect(tier2Radio(html)).toContain("checked");
    expect(tier2Radio(html)).not.toContain("disabled");
  });

  it("offers Tier 2 without verification when it is not required, with a warning", async () => {
    await i18n.changeLanguage(language);
    const html = text(
      render(NewPage, "/new", "/new?domain=example.com&tier=2", (client) =>
        client.setQueryData(
          ["eligibility", "example.com"],
          eligibility({ eligible: true, reason: null, verification_required: false }),
        ),
      ),
    );
    expect(tier2Radio(html)).toContain("checked");
    expect(tier2Radio(html)).not.toContain("disabled");
    expect(html).toContain(i18n.t("new.unverified"));
  });

  it("says in the summary when Tier 2 ran without verification", async () => {
    await i18n.changeLanguage(language);
    const html = text(
      layout(
        scan({
          tier2: {
            ...audit,
            verified_domain: null,
            verified_at: null,
            verified_by: null,
            recheck_ok: null,
            queries: { ...audit.queries, verified: false },
          },
        }),
      ),
    );
    expect(html).toContain(i18n.t("tier2Scan.unverified"));
  });

  it("explains refused Tier 2 starts", async () => {
    await i18n.changeLanguage(language);
    expect(createErrorMessage(new ApiError(409, "tier2_already_running"))).toBe(
      i18n.t("new.errors.tier2_already_running"),
    );
    expect(createErrorMessage(new ApiError(403, "tier2_expired"))).toBe(
      i18n.t("new.errors.tier2_expired"),
    );
    expect(createErrorMessage(new ApiError(403))).toBe(i18n.t("new.errors.forbidden"));
  });

  it("shows an open zone transfer like every other finding", async () => {
    await i18n.changeLanguage(language);
    const html = text(
      renderToString(
        <FindingCard
          finding={{
            id: "f1",
            asset_id: null,
            rule_id: "DNS-003",
            category: "dns",
            severity: "high",
            confidence: "high",
            title_tr: "Ad sunucusu zone transferine (AXFR) izin veriyor",
            title_en: "A nameserver allows zone transfers (AXFR)",
            evidence: {
              "axfr.open_servers": ["ns1.example.com"],
              "axfr.zone": "example.com",
              "axfr.record_count": 42,
            },
            explanation_tr: "Açıklama",
            explanation_en: "Explanation",
            remediation_tr: "Çözüm",
            remediation_en: "Fix",
            references: [],
          }}
        />,
      ),
    );
    expect(html).toContain("DNS-003");
    expect(html).toContain(i18n.t("severity.high"));
    expect(html).toContain(language === "tr" ? "zone transferine" : "allows zone transfers");
  });

  it("marks Tier 2 sources apart from passive ones", async () => {
    await i18n.changeLanguage(language);
    const active = renderToString(<SourceBadge source="dns_bruteforce" />);
    expect(active).toContain(i18n.t("sources.dns_bruteforce"));
    expect(active).toContain("Tier 2");
    expect(renderToString(<SourceBadge source="crtsh" />)).not.toContain("Tier 2");
  });
});
