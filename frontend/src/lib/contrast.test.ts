/// <reference types="node" />
/** WCAG AA for the text colour tokens on every background they are used on. */
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

const css = readFileSync(new URL("../index.css", import.meta.url), "utf8");

function luminance(token: string): number {
  const hex = new RegExp(`--color-${token}: #([0-9a-f]{6});`, "i").exec(css)?.[1];
  if (!hex) throw new Error(`no colour token "${token}"`);
  const [r = 0, g = 0, b = 0] = [0, 2, 4].map((start) => {
    const value = parseInt(hex.slice(start, start + 2), 16) / 255;
    return value <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrast(a: string, b: string): number {
  const [light = 0, dark = 0] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (light + 0.05) / (dark + 0.05);
}

describe.each(["foreground", "secondary", "subtle"])("%s text", (text) => {
  it.each(["background", "surface", "elevated", "muted"])("is readable on %s", (background) => {
    expect(contrast(text, background)).toBeGreaterThanOrEqual(4.5);
  });
});

const rgb = (token: string): number[] => {
  const hex = new RegExp(`--color-${token}: #([0-9a-f]{6});`, "i").exec(css)?.[1] ?? "";
  return [0, 2, 4].map((start) => parseInt(hex.slice(start, start + 2), 16));
};
const relative = (channels: number[]) => {
  const [r = 0, g = 0, b = 0] = channels.map((channel) => {
    const value = channel / 255;
    return value <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
};

/** Badge text on its own tint, as SEVERITY_BADGE draws it. */
describe.each(["critical", "high", "medium", "low"])("%s severity badge", (severity) => {
  it.each(["background", "surface", "elevated"])("is readable on %s", (background) => {
    const color = rgb(`severity-${severity}`);
    const lighter = severity === "critical" || severity === "low" ? "-text" : "";
    const text = rgb(`severity-${severity}${lighter}`);
    const tint = rgb(background).map((base, i) => base * 0.88 + (color[i] ?? 0) * 0.12);
    const [light = 0, dark = 0] = [relative(text), relative(tint)].sort((a, b) => b - a);
    expect((light + 0.05) / (dark + 0.05)).toBeGreaterThanOrEqual(4.5);
  });
});

/** The light report theme: tokens from the `.report` block, same checks on white. */
const block = (start: string) => {
  const from = css.indexOf(start);
  return css.slice(from, css.indexOf("}", from));
};
const reportCss = block(".report {");
const lightRgb = (token: string): number[] => {
  const hex = new RegExp(`--color-${token}: #([0-9a-f]{6});`, "i").exec(reportCss)?.[1];
  if (!hex) throw new Error(`no light colour token "${token}"`);
  return [0, 2, 4].map((start) => parseInt(hex.slice(start, start + 2), 16));
};
const ratio = (a: number[], b: number[]) => {
  const [light = 0, dark = 0] = [relative(a), relative(b)].sort((x, y) => y - x);
  return (light + 0.05) / (dark + 0.05);
};

describe("light report theme", () => {
  it.each(["foreground", "secondary", "subtle", "primary"])("%s text is readable", (text) => {
    for (const background of ["background", "elevated"]) {
      expect(ratio(lightRgb(text), lightRgb(background))).toBeGreaterThanOrEqual(4.5);
    }
  });

  it.each([
    "severity-critical",
    "severity-high",
    "severity-medium",
    "severity-low",
    "emerald-400",
    "lime-400",
    "yellow-400",
    "orange-400",
    "rose-400",
  ])("%s badge text is readable on its own tint", (token) => {
    const color = lightRgb(token);
    const tint = lightRgb("background").map((base, i) => base * 0.88 + (color[i] ?? 0) * 0.12);
    expect(ratio(color, tint)).toBeGreaterThanOrEqual(4.5);
  });

  it("is the same theme the print stylesheet uses", () => {
    const declarations = (text: string) => text.match(/--color-[\w-]+: [^;]+;/g) ?? [];
    expect(declarations(block("@media print {\n  :root {"))).toEqual(declarations(reportCss));
  });
});
