import { describe, expect, it } from "vitest";

import { tableLayout, DEFAULT_COLUMNS } from "@/features/subdomains/columns";
import { answeringHost, badCertificate, goodCertificate, silentHost } from "@/test/phase3";

import {
  addressesOfNames,
  exposureAddresses,
  internetDbFailure,
  nvdUrl,
  scanLimits,
  shortPattern,
  tlsProblems,
  tlsState,
  validityUsed,
  webCell,
  webSummary,
} from "./phase3";
import { toRows } from "./subdomains";

describe("TLS", () => {
  it("lists the problems of a certificate", () => {
    expect(tlsProblems(goodCertificate)).toEqual([]);
    expect(tlsProblems(badCertificate)).toEqual([
      "expired",
      "hostname_mismatch",
      "untrusted_root",
      "weak_signature",
      "weak_key",
      "legacy_protocol",
    ]);
  });

  it("reports a self-signed certificate only as that, and unknown trust as nothing", () => {
    const own = { ...goodCertificate, self_signed: true, trusted_chain: false };
    expect(tlsProblems(own)).toEqual(["self_signed"]);
    expect(tlsProblems({ ...goodCertificate, trusted_chain: null, hostname_match: null })).toEqual(
      [],
    );
  });

  it("separates a cut handshake from a failed one", () => {
    const failed = { host: "a.example.com", status: "handshake_failed" as const };
    expect(tlsState(failed)).toBe("handshake_failed");
    expect(tlsState({ ...failed, incomplete: true })).toBe("undecided");
  });

  it("measures how much of the validity is used", () => {
    expect(validityUsed("2026-01-01", "2026-01-11", 5)).toBe(0.5);
    expect(validityUsed("2026-01-01", "2026-01-11", -3)).toBe(1);
    expect(validityUsed(undefined, "2026-01-11", 5)).toBeNull();
  });
});

describe("web matrix", () => {
  it("turns checks into pass, fail or not judged", () => {
    expect(webCell(answeringHost, "https_redirect").pass).toBe(true);
    expect(webCell(answeringHost, "hsts").pass).toBe(false);
    expect(webCell(answeringHost, "frame")).toEqual({
      pass: true,
      value: "frame-ancestors 'none'",
    });
    expect(webCell(answeringHost, "referrer")).toEqual({ pass: true, value: "no-referrer" });
    expect(webCell(answeringHost, "permissions").pass).toBe(false);
    expect(webCell(answeringHost, "cookies")).toEqual({ pass: false, value: "sid" });
    expect(webCell(answeringHost, "security_txt").pass).toBeNull();
    expect(webCell({ ...answeringHost, cookies: [] }, "cookies").pass).toBeNull();
    expect(webCell(silentHost, "hsts")).toEqual({ pass: null, note: "no_answer" });
  });

  it("counts only hosts that could be judged", () => {
    const repeat = { ...answeringHost, host: "x.example.com", wildcard_default: true };
    const summary = webSummary([answeringHost, silentHost, repeat]);
    expect(summary.find((item) => item.column === "hsts")).toMatchObject({
      passing: 0,
      judged: 1,
    });
    expect(summary.find((item) => item.column === "security_txt")?.judged).toBe(0);
  });
});

describe("a host without HTTPS", () => {
  const plain = { ...answeringHost, https_offer: "silent" as const };

  it("fails the redirect column as no HTTPS and leaves HSTS unjudged", () => {
    expect(webCell(plain, "https_redirect")).toEqual({ pass: false, note: "no_https" });
    expect(webCell(plain, "hsts")).toEqual({ pass: null, note: "no_https" });
    expect(webCell(plain, "security_txt")).toEqual({ pass: null, note: "no_https" });
    expect(webCell(plain, "referrer").pass).toBe(true);
  });

  it("is told apart from a TLS connection problem", () => {
    const host = { host: "a.example.com", status: "unreachable" as const };
    expect(tlsState({ ...host, tls_coverage: "not_offered" })).toBe("not_offered");
    expect(tlsState({ ...host, tls_coverage: "failed" })).toBe("unreachable");
  });
});

describe("exposure", () => {
  it("links only well-formed CVE identifiers", () => {
    expect(nvdUrl("CVE-2024-0001")).toBe("https://nvd.nist.gov/vuln/detail/CVE-2024-0001");
    expect(nvdUrl("javascript:alert(1)")).toBeNull();
    expect(nvdUrl("CVE-2024-0001/../x")).toBeNull();
  });

  it("tells a failed lookup from an address without a record", () => {
    const base = { hosts: [], host_count: 0, found: false };
    const noRecord = { ...base, ip: "192.0.2.1", status: "no_record" as const };
    expect(internetDbFailure({ addresses: [noRecord] })).toBeUndefined();
    const failed = { ...base, ip: "192.0.2.2", status: "failed" as const };
    expect(
      internetDbFailure({
        addresses: [
          noRecord,
          { ...failed, error: "bad_response" },
          { ...failed, ip: "192.0.2.3", error: "unreachable" },
        ],
      }),
    ).toEqual({ reason: "unreachable", failed: 2, total: 3 });
  });

  it("keeps an address that both lookups missed", () => {
    const others = addressesOfNames([
      {
        id: "1",
        type: "subdomain",
        value: "a.example.com",
        attributes: { contact: "selected", a: ["192.0.2.1"] },
      },
      {
        id: "2",
        type: "subdomain",
        value: "p.example.com",
        attributes: { contact: "non_public", a: ["10.0.0.1"] },
      },
    ]);
    const [only, ...rest] = exposureAddresses({}, {}, others);
    expect(rest).toEqual([]);
    expect(only).toMatchObject({ ip: "192.0.2.1", host_count: 1 });
    expect(only?.internetdb).toBeUndefined();
  });
});

describe("scan coverage", () => {
  it("reads cut names and partial steps from the warnings", () => {
    expect(
      scanLimits([
        { name: "subdomain_dns", warnings: ["subdomain_limit|limit=5000|dropped=120"] },
        { name: "http", warnings: ["contact_incomplete|checked=66|total=100"] },
        { name: "dns" },
      ]),
    ).toEqual({ dropped: 120, partial: [{ collector: "http", checked: 66, total: 100 }] });
    expect(shortPattern("node#.example.com", "example.com")).toBe("node#");
  });
});

describe("subdomain rows", () => {
  it("reads what was inspected and ignores malformed values", () => {
    const [row] = toRows(
      [
        {
          id: "1",
          type: "subdomain",
          value: "a.example.com",
          attributes: {
            http: { reachable: true, status: 200, title: 5 },
            tls: { status: "ok", problems: ["expired", "made_up"] },
            technologies: [
              { name: "PHP", version: "8", source: "internetdb", ip: "192.0.2.1" },
              { name: "PHP", version: "8", source: "internetdb", ip: "192.0.2.2" },
              null,
            ],
            wildcard_probe: { verdict: "separate_vhost" },
          },
        },
      ],
      [],
    );
    expect(row?.http).toMatchObject({ status: 200, title: null });
    expect(row?.tls).toEqual({ status: "ok", problems: ["expired"] });
    expect(row?.technologies).toHaveLength(1);
    expect(row?.probe).toBe("separate_vhost");
  });

  it("fits the default columns on a 1280px screen", () => {
    // 1280 - expanded sidebar (240) - page padding (64) - scrollbar (16), in rem.
    expect(parseFloat(tableLayout(DEFAULT_COLUMNS, false).minWidth)).toBeLessThanOrEqual(60);
  });
});
