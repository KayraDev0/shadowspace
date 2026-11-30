/** Server-renders the Changes tab body from a fixture (no network, no DOM). */
import { renderToString } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { afterAll, describe, expect, it } from "vitest";

import i18n from "@/i18n";
import { tr } from "@/i18n/tr";
import type { DiffOut } from "@/lib/api/types";
import { diffFixture } from "@/test/diff";

import { DiffBody } from "./ChangesTab";

const RAW_KEY = new RegExp(`>(${Object.keys(tr).join("|")})\\.\\w+`);
const render = (diff: DiffOut) =>
  renderToString(
    <MemoryRouter>
      <DiffBody diff={diff} />
    </MemoryRouter>,
  ).replace(/<!-- -->/g, "");

afterAll(() => i18n.changeLanguage("tr"));

describe.each(["tr", "en"])("changes in %s", (language) => {
  it("renders every group without raw translation keys", async () => {
    await i18n.changeLanguage(language);
    const html = render(diffFixture);
    expect(html).not.toMatch(RAW_KEY);
    expect(html).toContain(
      language === "en" ? diffFixture.summary.text_en : diffFixture.summary.text_tr,
    );
  });
});

describe("changes", () => {
  it("marks each kind of change with text, not only colour", async () => {
    await i18n.changeLanguage("tr");
    const html = render(diffFixture);
    for (const text of ["Yeni", "Kayboldu", "Değişti", "Düzeldi", "Seviye değişti"]) {
      expect(html).toContain(text);
    }
  });

  it("shows changed attributes as before and after", async () => {
    await i18n.changeLanguage("tr");
    const html = render(diffFixture);
    expect(html).toContain("+192.0.2.7");
    expect(html).toMatch(/line-through">200<\/span>.*>301<\/span>/s);
  });

  it("keeps assets that could not be compared out of the gone group", async () => {
    await i18n.changeLanguage("tr");
    const html = render(diffFixture);
    const gone = html.slice(html.indexOf("Kaybolan varlıklar"), html.indexOf("Değişen varlıklar"));
    expect(gone).toContain("gone.example.com");
    expect(gone).not.toContain("unseen.example.com");
    expect(html).toContain("Kaynak taramalardan birinde başarısız oldu");
    expect(html).toContain("Kuralın ihtiyaç duyduğu veri eski taramada yok");
  });

  it("explains method and scope caveats", async () => {
    await i18n.changeLanguage("tr");
    const html = render(diffFixture);
    expect(html).toContain("Taramalar farklı kapsamla yapıldı");
    expect(html).toContain("HTTP_HOST_LIMIT");
    expect(html).toContain("Hesaplama yöntemi bilinmiyor");
    expect(html).toContain("Yöntem değişti");
  });

  it("calls a tier change a scope difference, apart from the other limits", async () => {
    await i18n.changeLanguage("tr");
    const html = render({
      ...diffFixture,
      scope: {
        ...diffFixture.scope,
        limits: [{ setting: "ALLOWED_TIER", base: 1, head: 2 }],
        sources: [],
      },
      assets: diffFixture.assets.map((item, index) =>
        index === 0 ? { ...item, change: "not_comparable", reason: "tier_changed" } : item,
      ),
    } as DiffOut);
    expect(html).toContain("Kapsam farkı (tier değişti)");
    expect(html).toContain("Tier 1 → Tier 2");
    expect(html).not.toContain("Taramalar farklı kapsamla yapıldı");
  });

  it("mentions name matching for older scans", async () => {
    await i18n.changeLanguage("en");
    const html = render({ ...diffFixture, matching: "names" });
    expect(html).toContain("matched by the names");
  });

  it("says when nothing changed", async () => {
    await i18n.changeLanguage("en");
    const html = render({
      ...diffFixture,
      assets: [],
      findings: diffFixture.findings.filter((item) => item.change === "persisting"),
      grades: [],
      summary: {
        ...diffFixture.summary,
        counts: { ...diffFixture.summary.counts, grades_changed: 0 },
      },
      scope: { ...diffFixture.scope, limits: [], sources: [], method_known: true },
    });
    expect(html).toContain("No differences between the two scans");
  });

  it("shows names dropped by changed noise filtering as a method change, not gone", async () => {
    await i18n.changeLanguage("tr");
    const html = render({
      ...diffFixture,
      assets: [
        {
          type: "subdomain",
          value: "25252fwww.example.com",
          change: "gone",
          comparable: false,
          reason: "method_changed",
        },
      ],
    });
    expect(html).not.toContain("Kaybolan varlıklar");
    expect(html).toContain("25252fwww.example.com");
    expect(html).toContain("Yöntem değişti");
    expect(html).toContain("Ad ayıklama yöntemi değişti");
  });
});
