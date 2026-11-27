import { describe, expect, it } from "vitest";

import { CATEGORIES } from "@/lib/categories";
import { TECH_CATEGORIES } from "@/lib/phase3";

import { en } from "./en";
import { tr } from "./tr";

const RULE_FILES = import.meta.glob<string>("../../../backend/app/rules/*.yaml", {
  query: "?raw",
  import: "default",
  eager: true,
});

const TECH_FILES = import.meta.glob<string>("../../../backend/app/rules/{tech,cpe}/*.yaml", {
  query: "?raw",
  import: "default",
  eager: true,
});

function leaves(tree: object, prefix = ""): [string, string][] {
  return Object.entries(tree).flatMap(([key, value]) =>
    typeof value === "string"
      ? [[`${prefix}${key}`, value] as [string, string]]
      : leaves(value as object, `${prefix}${key}.`),
  );
}

const placeholders = (tree: object) =>
  Object.fromEntries(
    leaves(tree).map(([key, value]) => [key, (value.match(/{{\w+}}/g) ?? []).sort().join()]),
  );

describe("translations", () => {
  it("have the same keys and placeholders in Turkish and English", () => {
    expect(placeholders(en)).toEqual(placeholders(tr));
  });

  it.each([
    ["tr", tr],
    ["en", en],
  ])("have no empty text in %s", (_language, tree) => {
    expect(leaves(tree).filter(([, value]) => !value.trim())).toEqual([]);
  });

  it("name every category used by the backend rules", () => {
    const used = Object.values(RULE_FILES).flatMap((text) =>
      [...text.matchAll(/^\s+category:\s*(\w+)/gm)].map((match) => match[1] ?? ""),
    );
    expect(used.length).toBeGreaterThan(0);
    expect([...new Set(used)].sort()).toEqual([...CATEGORIES].sort());
    for (const tree of [tr, en]) {
      expect(Object.keys(tree.category).sort()).toEqual([...CATEGORIES].sort());
    }
  });

  it("name every technology category the backend can report", () => {
    const used = Object.values(TECH_FILES).flatMap((text) =>
      [...text.matchAll(/\bcategory:\s*(\w+)/g)].map((match) => match[1] ?? ""),
    );
    expect(used.length).toBeGreaterThan(20);
    // The two extra ones are what unmapped InternetDB entries get.
    const expected = new Set([...used, "operating_system", "other"]);
    expect(
      [...expected].filter((name) => !(TECH_CATEGORIES as readonly string[]).includes(name)),
    ).toEqual([]);
    for (const tree of [tr, en]) {
      expect(Object.keys(tree.techCategory).sort()).toEqual([...TECH_CATEGORIES].sort());
    }
  });
});
