/// <reference types="node" />
/** Server-renders the report from a fixture; checks sections, languages and print rules. */
import { readFileSync } from "node:fs";
import { renderToString } from "react-dom/server";
import { afterAll, describe, expect, it } from "vitest";

import i18n from "@/i18n";
import { en } from "@/i18n/en";
import { tr } from "@/i18n/tr";
import type { Report } from "@/lib/api/types";
import { reportFixture } from "@/test/diff";

import { ReportDocument, safeEvidence } from "./ReportDocument";

const RAW_KEY = new RegExp(`>(${Object.keys(tr).join("|")})\\.\\w+`);
const COLLECTOR_FILES = import.meta.glob<string>("../../../../backend/app/collectors/*.py", {
  query: "?raw",
  import: "default",
  eager: true,
});

async function render(report: Report, lang: "tr" | "en") {
  await i18n.changeLanguage(lang);
  return renderToString(<ReportDocument report={report} lang={lang} />).replace(/<!-- -->/g, "");
}

afterAll(() => i18n.changeLanguage("tr"));

describe.each(["tr", "en"] as const)("report in %s", (lang) => {
  const text = lang === "tr" ? tr.report : en.report;

  it("renders every section in order without raw keys", async () => {
    const html = await render(reportFixture, lang);
    expect(html).not.toMatch(RAW_KEY);
    const order = [
      text.section.executive,
      text.section.changes,
      text.section.findings,
      text.section.appendix,
      text.section.methodology,
    ].map((title) => html.indexOf(title));
    expect(order.every((index) => index > 0)).toBe(true);
    expect([...order].sort((a, b) => a - b)).toEqual(order);
  });

  it("states in the methodology when Tier 2 ran without verification", async () => {
    const html = await render(
      {
        ...reportFixture,
        scope: {
          ...reportFixture.scope,
          allowed_tier: 2,
          tier2: {
            domain: "example.com",
            verified_domain: null,
            verified_at: null,
            verified_by: null,
            consent_at: "2026-11-27T15:49:00Z",
            recheck_at: null,
            recheck_ok: null,
            recheck_error: null,
            outcome: "completed",
            methods: ["dns_bruteforce"],
            queries: { bruteforce: 10, total: 10, verified: false },
            limits: { tier2_require_verification: false },
            duration_ms: 1000,
            stopped: false,
            finalized_at: "2026-11-27T15:51:05Z",
          },
        },
      },
      lang,
    );
    expect(html).toContain(text.methodology.tier2.notVerified);
    expect(html).toContain(text.methodology.tier2.skipped);
  });

  it("says on the cover when the report is demo data", async () => {
    const demo = await render(
      { ...reportFixture, investigation: { ...reportFixture.investigation, is_demo: true } },
      lang,
    );
    const demoText = (lang === "tr" ? tr : en).demo;
    expect(demo).toContain(demoText.badge);
    expect(demo).toContain(demoText.report);
    expect(await render(reportFixture, lang)).not.toContain(demoText.badge);
  });

  it("documents a Tier 2 scan in the methodology and the tier change", async () => {
    const html = await render(
      {
        ...reportFixture,
        scope: {
          ...reportFixture.scope,
          allowed_tier: 2,
          tier2: {
            domain: "example.com",
            verified_domain: "example.com",
            verified_at: "2026-11-20T09:00:00Z",
            verified_by: "ns1.example.net",
            consent_at: "2026-11-27T15:49:00Z",
            recheck_at: "2026-11-27T15:50:00Z",
            recheck_ok: true,
            recheck_error: null,
            outcome: "completed",
            methods: ["dns_bruteforce", "permutation", "axfr"],
            queries: {
              bruteforce: 900,
              permutation: 300,
              axfr: 2,
              total: 1202,
              limit_reached: null,
            },
            limits: { tier2_dns_qps: 20 },
            duration_ms: 65_000,
            stopped: false,
            finalized_at: "2026-11-27T15:51:05Z",
          },
        },
      },
      lang,
    );
    expect(html).not.toMatch(RAW_KEY);
    expect(html).toContain(text.methodology.tier2.title);
    expect(html).toContain(text.methodology.active);
    expect(html).toContain("ns1.example.net");
    expect(html).toContain("TIER2_DNS_QPS=20");
    expect(html).toMatch(/1[.,]202/);
    expect(html).toContain(lang === "tr" ? "1 dk 5 sn" : "1 min 5 s");
    expect(html).toContain("Tier 1 → Tier 2");
  });

  it("uses the report language for rule texts and the executive summary", async () => {
    const html = await render(reportFixture, lang);
    const finding = reportFixture.findings[0]!;
    expect(html).toContain(lang === "tr" ? finding.why_it_matters_tr : finding.why_it_matters_en);
    expect(html).not.toContain(
      lang === "tr" ? finding.why_it_matters_en : finding.why_it_matters_tr,
    );
    expect(html).toContain(
      (lang === "tr"
        ? reportFixture.executive.sentences_tr
        : reportFixture.executive.sentences_en)[0],
    );
    expect(html).toContain(text.methodology.legal);
  });
});

describe("report", () => {
  it("leaves out the changes section without a previous scan", async () => {
    const html = await render({ ...reportFixture, changes: null }, "tr");
    expect(html).not.toContain(tr.report.section.changes);
  });

  it("orders findings by severity, one card per rule", async () => {
    const html = await render(
      { ...reportFixture, findings: [...reportFixture.findings].reverse() },
      "en",
    );
    const findings = html.slice(html.indexOf('id="report-findings"'));
    expect(findings.indexOf("WEB-010")).toBeGreaterThan(0);
    expect(findings.indexOf("WEB-010")).toBeLessThan(findings.indexOf("EMAIL-008"));
    expect(html.match(/<article class="space-y-3 rounded-lg border/g)).toHaveLength(2);
  });

  it("never prints cookies, headers or raw bodies", async () => {
    const leaky = {
      ...reportFixture,
      findings: [
        {
          ...reportFixture.findings[0]!,
          evidence: [
            { key: "port", value: "443" },
            { key: "web.cookie", value: "session=SECRET-1" },
            { key: "set-cookie", value: "SECRET-2" },
            { key: "http.headers", value: "SECRET-3" },
            { key: "response.body", value: "SECRET-4" },
            { key: "raw", value: "SECRET-5" },
          ],
        },
      ],
    };
    expect(safeEvidence(leaky.findings[0]!).map((item) => item.key)).toEqual(["port"]);
    expect(await render(leaky, "tr")).not.toMatch(/SECRET/);
  });

  it("names and describes every collector the backend has", () => {
    const names = Object.values(COLLECTOR_FILES).flatMap((source) =>
      [...source.matchAll(/^\s+name = "(\w+)"/gm)].map((match) => match[1] ?? ""),
    );
    expect(names.length).toBeGreaterThan(10);
    for (const tree of [tr, en]) {
      const missing = names.filter(
        (name) =>
          !(name in tree.collectors) ||
          !(name in tree.report.source) ||
          !tree.report.source[name as never],
      );
      expect(missing).toEqual([]);
    }
  });

  it("puts the overview sentence and every category grade on the cover", async () => {
    const html = await render(reportFixture, "en");
    const cover = html.slice(0, html.indexOf("</header>"));
    expect(cover).toContain(reportFixture.executive.sentences_en[0]);
    for (const grade of reportFixture.grades)
      expect(cover).toContain(`aria-label="${grade.grade}"`);
  });

  it("keeps cards and tables from breaking across pages", async () => {
    const html = await render(reportFixture, "tr");
    expect(html).toMatch(/<article class="[^"]*break-inside-avoid/);
    expect(html).toContain("print:break-after-page");
  });
});

describe("print stylesheet", () => {
  const css = readFileSync(new URL("../../index.css", import.meta.url), "utf8");
  const print = css.slice(css.indexOf("@media print"));

  it("prints on A4 in the light theme", () => {
    expect(css).toMatch(/@page\s*{\s*size: A4;/);
    expect(print).toMatch(/:root\s*{[^}]*--color-background: #ffffff;/);
    expect(print).toMatch(/print-color-adjust: exact/);
  });

  it("hides the toolbar and keeps headings with their content", () => {
    expect(print).toMatch(/\.print-hidden\s*{\s*display: none !important;/);
    expect(print).toMatch(/h1,\s*h2,\s*h3\s*{\s*break-after: avoid;/);
  });
});
