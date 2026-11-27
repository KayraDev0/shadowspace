import { describe, expect, it } from "vitest";

import { formatDate, formatEvidence, looksLikeDomain } from "./format";
import { SEVERITIES, totalFindings } from "./severity";

describe("format", () => {
  it("shows a dash for missing or invalid dates", () => {
    expect(formatDate(null, "tr")).toBe("—");
    expect(formatDate("not a date", "en")).toBe("—");
    expect(formatDate("2027-08-13T04:00:00+00:00", "en")).toContain("2027");
  });

  it("renders evidence values without hiding false or empty ones", () => {
    expect(formatEvidence(false)).toBe("false");
    expect(formatEvidence(0)).toBe("0");
    expect(formatEvidence(null)).toBe("—");
    expect(formatEvidence([])).toBe("[]");
    expect(formatEvidence(["a", "b"])).toBe("a\nb");
  });

  it("recognises input worth offering as a scan", () => {
    expect(looksLikeDomain("example.com")).toBe(true);
    expect(looksLikeDomain("münchen.de")).toBe(true);
    expect(looksLikeDomain("settings")).toBe(false);
    expect(looksLikeDomain("http://example.com")).toBe(false);
  });
});

describe("severity", () => {
  it("is ordered from most to least severe and sums counts", () => {
    expect(SEVERITIES[0]).toBe("critical");
    expect(totalFindings({ info: 1, low: 2, medium: 0, high: 3, critical: 0 })).toBe(6);
  });
});
