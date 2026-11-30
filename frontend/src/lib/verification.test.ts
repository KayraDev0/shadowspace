import { describe, expect, it } from "vitest";

import type { Verification } from "@/lib/api/types";

import { displayStatus, shortRecordName } from "./verification";

const NOW = Date.parse("2026-11-30T12:00:00Z");

const item = (over: Partial<Verification>): Verification => ({
  id: "1",
  domain: "example.com",
  method: "dns_txt",
  status: "pending",
  record_name: "_shadowspace-challenge.example.com",
  created_at: "2026-11-29T12:00:00Z",
  verified_at: null,
  expires_at: "2026-12-06T12:00:00Z",
  last_checked_at: null,
  last_error: null,
  verified_by: null,
  ...over,
});

describe("verification status", () => {
  it("shows a failed check as failed and a fresh one as pending", () => {
    expect(displayStatus(item({}), NOW)).toBe("pending");
    expect(displayStatus(item({ last_error: "record_not_found" }), NOW)).toBe("failed");
  });

  it("keeps verified, revoked and expired, and expires past the date", () => {
    expect(displayStatus(item({ status: "verified" }), NOW)).toBe("verified");
    expect(displayStatus(item({ status: "revoked", last_error: "revoked_by_user" }), NOW)).toBe(
      "revoked",
    );
    expect(
      displayStatus(item({ status: "verified", expires_at: "2026-11-01T00:00:00Z" }), NOW),
    ).toBe("expired");
  });

  it("drops the zone for panels that add it", () => {
    expect(shortRecordName("_shadowspace-challenge.example.com", "example.com")).toBe(
      "_shadowspace-challenge",
    );
  });
});
