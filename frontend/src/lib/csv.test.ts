import { describe, expect, it } from "vitest";

import { toCsv } from "./csv";

describe("toCsv", () => {
  it("quotes separators, quotes and line breaks", () => {
    expect(toCsv([["a,b", 'say "hi"', "x\ny", "plain"]])).toBe(
      '"a,b","say ""hi""","x\ny",plain\r\n',
    );
  });

  it.each(["=1+1", "+1", "-1", "@SUM(A1)", "\tx"])("defuses the formula %j", (value) => {
    expect(toCsv([[value]]).startsWith(`'${value}`)).toBe(true);
  });
});
