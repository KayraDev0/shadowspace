/**
 * Server-renders every page with realistic data. This catches render crashes and
 * missing translation keys without a browser; it does not check layout or effects.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { ComponentType } from "react";
import { renderToString } from "react-dom/server";
import { MemoryRouter, Outlet, Route, Routes } from "react-router-dom";
import { describe, expect, it } from "vitest";

import DnsTab from "@/features/dns/DnsTab";
import DashboardPage from "@/features/dashboard/DashboardPage";
import DomainTab from "@/features/domain/DomainTab";
import EmailTab from "@/features/email/EmailTab";
import ExposureTab from "@/features/exposure/ExposureTab";
import SslTab from "@/features/ssl/SslTab";
import TechnologiesTab from "@/features/technologies/TechnologiesTab";
import WebTab from "@/features/web/WebTab";
import { phase3Facts, takeoverFinding, cveFinding } from "@/test/phase3";
import { FindingCard } from "@/components/shared/FindingCard";
import FindingsTab from "@/features/findings/FindingsTab";
import GraphTab from "@/features/graph/GraphTab";
import { graphFixture } from "@/test/graph";
import InvestigationLayout from "@/features/investigations/InvestigationLayout";
import { LimitChanges } from "@/features/investigations/LimitChanges";
import ListPage from "@/features/investigations/ListPage";
import NewPage from "@/features/investigations/NewPage";
import OverviewTab from "@/features/investigations/OverviewTab";
import SubdomainsTab from "@/features/subdomains/SubdomainsTab";
import SettingsPage from "@/features/settings/SettingsPage";
import i18n from "@/i18n";
import { tr } from "@/i18n/tr";
import type { Asset, Finding, InvestigationDetail, InvestigationList } from "@/lib/api/types";

const counts = { info: 0, low: 1, medium: 1, high: 0, critical: 0 };
const summary = {
  id: "11111111-1111-1111-1111-111111111111",
  domain: "example.com",
  registrable_domain: "example.com",
  allowed_tier: 1,
  status: "done" as const,
  progress: 100,
  created_at: "2026-11-26T10:00:00Z",
  finished_at: "2026-11-26T10:00:02Z",
  is_demo: false,
};

const detail: InvestigationDetail = {
  ...summary,
  collectors: [
    {
      name: "dns",
      tier: 1,
      status: "done",
      duration_ms: 90,
      errors: ["x failed"],
      warnings: ["http_status|status=502"],
    },
  ],
  grades: [
    {
      category: "email",
      grade: "C",
      reason: "worst_severity",
      worst_severity: "medium",
      rule_ids: ["EMAIL-003"],
      incomplete: true,
      coverage: [],
      https_unseen: 0,
    },
    {
      category: "dns",
      grade: null,
      reason: "not_evaluated",
      worst_severity: null,
      rule_ids: [],
      incomplete: true,
      coverage: [],
      https_unseen: 0,
    },
    {
      category: "subdomain",
      grade: "A",
      reason: "no_issues",
      worst_severity: null,
      rule_ids: [],
      incomplete: false,
      coverage: [],
      https_unseen: 0,
    },
  ],
  finding_counts: counts,
  changed_limits: [],
  asset_counts: { domain: 1, ns: 2, ip: 2, mx: 1, txt: 3 },
  facts: {
    ...phase3Facts,
    subdomain: {
      counts: {
        total: 2,
        resolved: 1,
        unresolved: 0,
        wildcard: 1,
        unknown: 0,
        archive_only: 1,
      },
      sources: { crtsh: 2, cname: 1 },
      wildcard: { enabled: true, zones: [{ zone: "example.com", a: ["192.0.2.99"] }] },
      discarded: {
        count: 1,
        names: [{ name: "a.org.example.com", reason: "embedded_domain", related: null }],
      },
    },
    domain: {
      found: true,
      source: "rdap",
      registrable_domain: "example.com",
      registrar: "Example Registrar",
      days_until_expiry: 260,
      registrant: { name: "redacted" },
      nameservers: ["ns1.example.com"],
    },
    dns: {
      exists: true,
      records: { A: { name: "example.com", status: "ok", values: ["192.0.2.10"], ttl: 300 } },
      caa: { present: false, records: [] },
      dnssec: { enabled: null },
    },
    email: {
      spf: { present: true, records: ["v=spf1 -all"], all: "-all", lookup_count: 0 },
      dmarc: { present: true, valid: true, policy: "none", pct: 100, rua: [] },
      dkim: { found: false, selectors: [], checked: ["google"] },
      mx: { present: true, null_mx: true },
    },
  },
};

const finding: Finding = {
  id: "22222222-2222-2222-2222-222222222222",
  asset_id: null,
  rule_id: "EMAIL-003",
  category: "email",
  severity: "medium",
  confidence: "high",
  title_tr: "DMARC politikası none",
  title_en: "DMARC policy is none",
  evidence: { "email.dmarc.policy": "none" },
  explanation_tr: "Açıklama",
  explanation_en: "Explanation",
  remediation_tr: "Çözüm",
  remediation_en: "Fix",
  references: ["https://www.rfc-editor.org/rfc/rfc7489"],
};

const list: InvestigationList = {
  items: [{ ...summary, finding_counts: counts }],
  total: 1,
  limit: 100,
  offset: 0,
  severity_totals: counts,
};

const SUBDOMAINS: Asset[] = [
  {
    id: "33333333-3333-3333-3333-333333333333",
    type: "subdomain",
    value: "dev.example.com",
    attributes: {
      status: "resolved",
      confidence: "high",
      a: ["192.0.2.20"],
      sources: ["crtsh", "cname", "axfr"],
    },
  },
  {
    id: "44444444-4444-4444-4444-444444444444",
    type: "subdomain",
    value: "tset.example.com",
    attributes: {
      status: "unresolved",
      confidence: "low",
      suspicious: true,
      suspicion: { reason: "typo", related: "test.example.com" },
      sources: ["wayback"],
    },
  },
];

function render(Page: ComponentType, data: InvestigationDetail = detail, search = ""): string {
  const client = new QueryClient();
  const findings = { items: [finding], total: 1, limit: 500, offset: 0 };
  client.setQueryData(["investigations", 10, 0], list);
  client.setQueryData(["investigations", 100, 0], list);
  client.setQueryData(["investigation", data.id], data);
  client.setQueryData(["findings", data.id, { limit: 5 }], findings);
  client.setQueryData(
    ["findings", data.id, { severity: undefined, category: undefined }],
    findings,
  );
  client.setQueryData(["subdomains", data.id], SUBDOMAINS);
  client.setQueryData(
    [
      "graph",
      data.id,
      { archive: false, withFindings: false, expand: [], groupIp: false, changes: false },
    ],
    graphFixture,
  );
  client.setQueryData(["findings", data.id, {}], findings);
  client.setQueryData(["findings", data.id, { category: "subdomain" }], findings);
  const path = Page === InvestigationLayout ? "/investigations/:id" : "/page";
  return renderToString(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[path.replace(":id", data.id) + search]}>
        <Routes>
          <Route element={<Outlet context={data} />}>
            <Route path={path} element={<Page />} />
          </Route>
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

/** A missing key renders as the key itself, e.g. "domainTab.registrar". */
const RAW_KEY = new RegExp(`>(${Object.keys(tr).join("|")})\\.\\w+`);

const PAGES: [string, ComponentType, string][] = [
  ["dashboard", DashboardPage, "example.com"],
  ["list", ListPage, "example.com"],
  ["new", NewPage, "example.com"],
  ["settings", SettingsPage, "English"],
  ["overview", OverviewTab, "?confidence=low"],
  ["domain", DomainTab, "Example Registrar"],
  ["dns", DnsTab, "192.0.2.10"],
  ["email", EmailTab, "v=spf1 -all"],
  ["findings", FindingsTab, "EMAIL-003"],
  ["subdomains", SubdomainsTab, "dev.example.com"],
  ["ssl", SslTab, "old.example.com"],
  ["web", WebTab, "silent.example.com"],
  ["technologies", TechnologiesTab, "Example Server"],
  ["exposure", ExposureTab, "192.0.2.10"],
  ["graph", GraphTab, "graph-keyboard-help"],
  ["layout", InvestigationLayout, "example.com"],
];

describe.each(["tr", "en"])("pages render in %s", (language) => {
  it.each(PAGES)("%s", async (_name, Page, expected) => {
    await i18n.changeLanguage(language);
    const html = render(Page);
    expect(html).toContain(expected);
    expect(html).not.toMatch(RAW_KEY);
    expect(html).not.toContain("http_status");
  });

  it("marks names found by Tier 2 with their source", async () => {
    await i18n.changeLanguage(language);
    const html = render(SubdomainsTab);
    expect(html).toContain(i18n.t("sources.axfr"));
    expect(html).toContain("(Tier 2)");
  });

  it("hides unverified names until asked", async () => {
    await i18n.changeLanguage(language);
    const hidden = render(SubdomainsTab);
    expect(hidden).not.toContain("tset.example.com");
    expect(hidden).toContain(i18n.t("subdomains.showUnverified", { total: 1 }));
    expect(hidden).toContain(i18n.t("subdomains.discardedTitle", { total: 1 }));
    for (const search of ["?unverified=1", "?confidence=low"]) {
      const shown = render(SubdomainsTab, detail, search);
      expect(shown).toContain("tset.example.com");
      expect(shown).toContain(i18n.t("subdomains.archiveBadge"));
      expect(shown).toContain(i18n.t("noiseReasonRelated.typo", { name: "test.example.com" }));
      expect(shown).not.toMatch(RAW_KEY);
    }
  });

  it("renders progress, failure and empty-fact states", async () => {
    await i18n.changeLanguage(language);
    for (const status of ["pending", "running", "failed"] as const) {
      const running: InvestigationDetail = {
        ...detail,
        status,
        progress: 30,
        collectors: [
          {
            name: "crtsh",
            tier: 0,
            status: "done",
            duration_ms: 5,
            errors: [],
            stats: { found: 7 },
          },
          {
            name: "subdomain_dns",
            tier: 1,
            status: "running",
            duration_ms: null,
            errors: [],
            stats: { found: 9, total: 9, checked: 4, resolved: 3 },
          },
        ],
      };
      const html = render(InvestigationLayout, running);
      expect(html).not.toMatch(RAW_KEY);
      if (status !== "failed") expect(html).toContain("4 / 9");
    }
    const empty = { ...detail, facts: {}, asset_counts: {}, grades: [] };
    for (const Page of [
      OverviewTab,
      DomainTab,
      DnsTab,
      EmailTab,
      SubdomainsTab,
      SslTab,
      WebTab,
      TechnologiesTab,
      ExposureTab,
    ]) {
      expect(render(Page, empty)).not.toMatch(RAW_KEY);
    }
  });

  it("warns about a takeover candidate first, and says it is unverified", async () => {
    await i18n.changeLanguage(language);
    const html = render(OverviewTab);
    const alert = html.indexOf("takeover-alert");
    expect(alert).toBeGreaterThan(-1);
    expect(alert).toBeLessThan(html.indexOf(i18n.t("overview.grades")));
    expect(html).toContain(i18n.t("takeover.unverified"));
    expect(html).toContain("gone.example.net");
    const count = new Intl.NumberFormat(language).format(9844);
    expect(html.replaceAll("<!-- -->", "")).toContain(`node#: 44/${count}`);
    expect(render(OverviewTab, { ...detail, facts: {} })).not.toContain("takeover-alert");
  });

  it("shows takeover chains and keeps CVE lists collapsed", async () => {
    await i18n.changeLanguage(language);
    const takeover = renderToString(<FindingCard finding={takeoverFinding} />);
    expect(takeover).toContain("gone.example.net");
    expect(takeover).toContain(i18n.t("takeover.unverified"));
    const cves = renderToString(<FindingCard finding={cveFinding} />);
    expect(cves).toContain(i18n.t("exposure.unverifiedNote").replaceAll("'", "&#x27;"));
    expect(cves).toContain(
      i18n.t("exposure.cveSummary", { total: "161" }).replaceAll("'", "&#x27;"),
    );
    expect(cves).not.toContain("CVE-2024-0001");
    expect(cves).not.toContain("<details open");
  });

  it("shows hosts without an answer as a state, not as a problem", async () => {
    await i18n.changeLanguage(language);
    const ssl = render(SslTab);
    expect(ssl).toContain(i18n.t("tlsState.closed"));
    expect(ssl).toContain(i18n.t("tlsState.undecided"));
    expect(render(SslTab, detail, "?problems=1")).not.toContain("shut.example.com");
    expect(render(WebTab)).toContain(i18n.t("webTab.portsUnavailable"));
    const exposure = render(ExposureTab);
    expect(exposure).toContain(i18n.t("exposure.noRecord"));
    expect(exposure).not.toContain("javascript:");
    expect(exposure).toContain(i18n.t("exposure.notQueried"));
    expect(exposure).toContain(i18n.t("internetDbError.unreachable"));
  });

  it("claims there is no record only when InternetDB said so", async () => {
    await i18n.changeLanguage(language);
    const summary = (addresses: object[]) =>
      render(OverviewTab, {
        ...detail,
        facts: {
          ...detail.facts,
          internetdb: { checked: null, addresses },
        },
      }).replaceAll("&#x27;", "'");
    const record = i18n.t("overview.noInternetDbRecord");
    // A scan from before failed lookups were recorded.
    expect(summary([])).toContain(i18n.t("overview.noInternetDb"));
    expect(summary([])).not.toContain(record);
    const answered = { ip: "192.0.2.1", hosts: [], host_count: 0, found: false };
    expect(summary([{ ...answered, status: "no_record" }])).toContain(record);
  });

  it("spells out what a rescan would do differently", async () => {
    await i18n.changeLanguage(language);
    const html = renderToString(
      <LimitChanges changed={[{ setting: "HTTP_HOST_LIMIT", used: 1, current: 100 }]} />,
    ).replaceAll("&#x27;", "'");
    expect(html).toContain(i18n.t("rescan.values", { used: "1", current: "100" }));
    expect(html).toContain(i18n.t("rescan.moreHosts", { current: "100" }));
    expect(html.replaceAll("<!-- -->", "")).toContain("HTTP_HOST_LIMIT=1 make dev");
  });

  it("says in the finding when a result came from the retry", async () => {
    await i18n.changeLanguage(language);
    const retry = { protocol: "TLSv1.2", group: "secp256r1", cipher: "EXAMPLE-CIPHER" };
    const html = renderToString(
      <FindingCard
        finding={{
          ...takeoverFinding,
          rule_id: "TLS-008",
          category: "tls",
          evidence: {
            "tls.untrusted_root.names": [
              { host: "old.example.com", classic_key_exchange_retry: retry },
            ],
          },
        }}
      />,
    );
    expect(html).toContain(i18n.t("classicRetry.note"));
    expect(html).toContain(i18n.t("classicRetry.group", { value: "secp256r1" }));
    expect(html).toContain("EXAMPLE-CIPHER");
  });

  it("labels unused TLS and the host limit instead of calling data incomplete", async () => {
    await i18n.changeLanguage(language);
    const none = { worst_severity: null, rule_ids: [] };
    const unused: InvestigationDetail = {
      ...detail,
      grades: [
        {
          ...none,
          category: "tls",
          grade: null,
          reason: "tls_not_used",
          incomplete: false,
          coverage: [
            { limit: "host", selected: 4, total: 9, at_least: false },
            { limit: "subdomain", selected: 100, total: 1000, at_least: true },
          ],
          https_unseen: 0,
        },
      ],
      facts: {
        ...detail.facts,
        tls: {
          checked: null,
          hosts: [
            { host: "plain.example.com", status: "unreachable", tls_coverage: "not_offered" },
          ],
        },
      },
    };
    const clean = (html: string) => html.replaceAll("&#x27;", "'").replaceAll("<!-- -->", "");
    const overview = clean(render(OverviewTab, unused));
    expect(overview).toContain(i18n.t("grade.tlsNotUsed"));
    expect(overview).toContain(i18n.t("coverageLimit.host", { selected: "4", total: "9" }));
    const thousand = new Intl.NumberFormat(language).format(1000);
    expect(overview).toContain(
      i18n.t("coverageLimit.subdomain", {
        selected: "100",
        total: i18n.t("coverageLimit.atLeast", { total: thousand }),
      }),
    );
    expect(overview).not.toContain(i18n.t("grade.incomplete"));
    const ssl = clean(render(SslTab, unused));
    expect(ssl).toContain(i18n.t("ssl.notOfferedNote"));
    expect(ssl).toContain(`/investigations/${detail.id}/findings?category=web`);
    expect(ssl).not.toContain(i18n.t("ssl.noneExamined"));
  });

  it("says why a web grade lacks the HTTPS checks", async () => {
    await i18n.changeLanguage(language);
    const [first] = detail.grades;
    const web: InvestigationDetail = {
      ...detail,
      grades: [{ ...first!, category: "web", incomplete: true, https_unseen: 2 }],
    };
    const html = render(OverviewTab, web).replaceAll("&#x27;", "'");
    expect(html).toContain(i18n.t("grade.incomplete"));
    expect(html).toContain(i18n.t("grade.httpsUnseen", { total: "2" }));
  });

  it("says on how many hosts unused TLS was verified", async () => {
    await i18n.changeLanguage(language);
    const [first] = detail.grades;
    const hosts = (["not_offered", "not_offered", "no_answer"] as const).map((coverage, i) => ({
      host: `h${i}.example.com`,
      status: "unreachable" as const,
      tls_coverage: coverage,
    }));
    const data: InvestigationDetail = {
      ...detail,
      grades: [
        { ...first!, category: "tls", grade: null, reason: "tls_not_used", incomplete: true },
      ],
      facts: { ...detail.facts, tls: { checked: null, hosts } },
    };
    const overview = render(OverviewTab, data).replaceAll("&#x27;", "'");
    expect(overview).toContain(i18n.t("grade.incompleteUngraded"));
    expect(overview).toContain(i18n.t("grade.verifiedOn", { verified: "2", total: "3" }));
    const ssl = render(SslTab, data).replaceAll("&#x27;", "'");
    expect(ssl).toContain(
      i18n.t("ssl.breakdown", { total: 3, examined: 0, notOffered: 2, unseen: 1 }),
    );
  });

  it("labels a takeover check without any CNAME instead of grading it", async () => {
    await i18n.changeLanguage(language);
    const [first] = detail.grades;
    const data: InvestigationDetail = {
      ...detail,
      grades: [
        { ...first!, category: "takeover", grade: null, reason: "no_cname", incomplete: false },
      ],
      facts: { ...detail.facts, takeover: { checked: 7, third_party: 0 } },
    };
    const html = render(OverviewTab, data).replaceAll("&#x27;", "'");
    expect(html).toContain(i18n.t("grade.noCname"));
    expect(html).toContain(i18n.t("grade.no_cname"));
    expect(html).not.toContain(i18n.t("overview.noCandidate"));
  });
});
