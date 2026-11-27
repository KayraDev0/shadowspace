import { describe, expect, it } from "vitest";

import i18n from "@/i18n";
import { en } from "@/i18n/en";
import { tr } from "@/i18n/tr";

import { parseMessage, translateMessage } from "./messages";

const SOURCES = import.meta.glob<string>("../../../backend/app/{collectors,services}/*.py", {
  query: "?raw",
  import: "default",
  eager: true,
});
const code = Object.values(SOURCES).join("\n");
const matches = (pattern: RegExp) => [...code.matchAll(pattern)].map((match) => match[1] ?? "");

const translate = (raw: string) =>
  translateMessage(raw, {
    t: (key, params) => String(i18n.t(key as never, params as never)),
    exists: (key) => i18n.exists(key),
  });

describe("collector messages", () => {
  it("parses codes with and without values", () => {
    expect(parseMessage("rate_limited")).toEqual({ code: "rate_limited", params: {} });
    expect(parseMessage("rdap_failed|reason=a=b")).toEqual({
      code: "rdap_failed",
      params: { reason: "a=b" },
    });
  });

  it("fills in values", async () => {
    await i18n.changeLanguage("en");
    expect(translate("http_status|status=502")).toContain("502");
    expect(translate("verification_incomplete|checked=3|total=9")).toMatch(/3.*9/);
  });

  it("shows unknown text unchanged", () => {
    expect(translate("DNS lookup failed: timeout")).toBe("DNS lookup failed: timeout");
    expect(translate("brand_new_code|x=1")).toBe("brand_new_code|x=1");
  });

  it("translates every code the backend can send", () => {
    const codes = new Set([
      ...matches(/(?:\bmessage|SourceError)\(\s*"(\w+)"/g),
      // Written as a literal when a scan is interrupted.
      "interrupted",
    ]);
    expect(codes.size).toBeGreaterThan(20);
    for (const tree of [tr, en]) {
      expect([...codes].filter((item) => !(item in tree.messages))).toEqual([]);
    }
  });

  it("names every collector", () => {
    const names = matches(/^ {4}name = "(\w+)"/gm);
    expect(names.length).toBeGreaterThanOrEqual(10);
    for (const tree of [tr, en]) {
      expect(names.filter((name) => !(name in tree.collectors))).toEqual([]);
    }
  });
});
