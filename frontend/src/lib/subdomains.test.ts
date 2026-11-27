import { describe, expect, it } from "vitest";

import type { Asset, Finding } from "@/lib/api/types";

import {
  confidenceWeight,
  filterRows,
  findingWeight,
  noiseKey,
  toDiscarded,
  toRows,
} from "./subdomains";

const asset = (value: string, attributes: Record<string, unknown>) =>
  ({ id: value, type: "subdomain", value, attributes }) as unknown as Asset;
const finding = (rule_id: string, severity: string, evidence: Record<string, unknown>) =>
  ({ id: rule_id, rule_id, severity, evidence }) as unknown as Finding;

const rows = toRows(
  [
    asset("dev.example.com", { status: "resolved", a: ["192.0.2.1"], sources: ["crtsh"] }),
    asset("old.example.com", { status: "unresolved", dns_error: true, sources: ["otx"] }),
    asset("x.example.com", { status: "wildcard", sources: ["crtsh", "otx"] }),
    asset("raw.example.com", { sources: ["wayback"] }),
  ],
  [
    finding("INFO", "info", { "subdomain.sensitive.names": ["dev.example.com"] }),
    finding("LOW", "low", {
      "subdomain.private_ip.names": [{ name: "dev.example.com", ips: ["10.0.0.1"] }],
      "subdomain.private_ip.count": 1,
    }),
  ],
);

describe("subdomain rows", () => {
  it("treats failed or missing lookups as unknown", () => {
    expect(rows.map((row) => row.status)).toEqual(["resolved", "unknown", "wildcard", "unknown"]);
  });

  it("lists resolving names first and unconfirmed archive names last", () => {
    const ordered = toRows(
      [
        asset("a.example.com", { status: "unresolved", confidence: "low", suspicious: true }),
        asset("b.example.com", { status: "unresolved", confidence: "high" }),
        asset("c.example.com", { status: "resolved", confidence: "high" }),
        asset("d.example.com", { status: "wildcard", confidence: "low" }),
        asset("e.example.com", { status: "resolved", confidence: "high" }),
      ],
      [],
    );
    expect(ordered.map((row) => row.name[0])).toEqual(["c", "e", "b", "a", "d"]);
    // Unconfirmed names are hidden unless asked for.
    expect(filterRows(ordered, {}).map((row) => row.name[0])).toEqual(["c", "e", "b"]);
    expect(filterRows(ordered, { unverified: true })).toHaveLength(5);
    expect(filterRows(ordered, { unverified: true, confidence: "low" })).toHaveLength(2);
    expect(ordered.find((row) => row.suspicious)?.name).toBe("a.example.com");
    expect(confidenceWeight(ordered[0]!)).toBeGreaterThan(confidenceWeight(ordered[4]!));
  });

  it("attaches findings by name, most severe first", () => {
    expect(rows[0]?.findings.map((item) => item.rule_id)).toEqual(["LOW", "INFO"]);
    expect(rows[1]?.findings).toEqual([]);
    expect(findingWeight(rows[0]!)).toBeGreaterThan(findingWeight(rows[1]!));
  });

  it("reads why names were flagged or dropped, ignoring what it does not know", () => {
    const [row] = toRows(
      [
        asset("tset.example.com", {
          suspicious: true,
          suspicion: { reason: "typo", related: "test.example.com" },
        }),
      ],
      [],
    );
    expect(row?.suspicion).toEqual({ reason: "typo", related: "test.example.com" });
    expect(noiseKey(row!.suspicion!)).toBe("noiseReasonRelated.typo");
    const dropped = toDiscarded([
      { name: "a.org.example.com", reason: "embedded_domain", related: null },
      { name: "b.example.com", reason: "something_new" },
      null,
    ]);
    expect(dropped.map((item) => item.name)).toEqual(["a.org.example.com"]);
    expect(noiseKey(dropped[0]!)).toBe("noiseReason.embedded_domain");
  });

  it("filters by status and source together", () => {
    expect(filterRows(rows, {})).toHaveLength(4);
    expect(filterRows(rows, { source: "otx" })).toHaveLength(2);
    expect(filterRows(rows, { source: "otx", status: "wildcard" })).toHaveLength(1);
  });
});
