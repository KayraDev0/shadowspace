/** Deleting scans: buttons on the list and the scan page, and the API call. */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { ComponentType } from "react";
import { renderToString } from "react-dom/server";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import InvestigationLayout from "@/features/investigations/InvestigationLayout";
import ListPage from "@/features/investigations/ListPage";
import i18n from "@/i18n";
import { tr } from "@/i18n/tr";
import { api, ApiError } from "@/lib/api/client";
import type { InvestigationDetail, InvestigationListItem } from "@/lib/api/types";

const ID = "11111111-1111-1111-1111-111111111111";
const counts = { info: 0, low: 0, medium: 0, high: 0, critical: 0 };
const base = {
  id: ID,
  domain: "example.com",
  registrable_domain: "example.com",
  allowed_tier: 1,
  status: "done" as const,
  progress: 100,
  created_at: "2026-11-30T10:00:00Z",
  finished_at: "2026-11-30T10:00:05Z",
  is_demo: false,
};
const item = (over: Partial<InvestigationListItem>): InvestigationListItem => ({
  ...base,
  finding_counts: counts,
  ...over,
});

function render(Page: ComponentType, path: string, url: string, seed: (c: QueryClient) => void) {
  const client = new QueryClient();
  seed(client);
  return renderToString(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[url]}>
        <Routes>
          <Route path={path} element={<Page />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  ).replace(/<!-- -->/g, "");
}

const RAW_KEY = new RegExp(`>(${Object.keys(tr).join("|")})\\.\\w+`);
const button = (html: string, label: string) =>
  new RegExp(`<button[^>]*aria-label="${label}"[^>]*>`).exec(html)?.[0] ?? "";

afterEach(() => vi.unstubAllGlobals());

describe.each(["tr", "en"])("deleting scans in %s", (language) => {
  it("offers a delete button per row, disabled while a scan runs", async () => {
    await i18n.changeLanguage(language);
    const html = render(ListPage, "/investigations", "/investigations", (client) =>
      client.setQueryData(["investigations", 100, 0], {
        items: [
          item({}),
          item({
            id: "22222222-2222-2222-2222-222222222222",
            domain: "run.example.com",
            status: "running",
          }),
        ],
        total: 2,
        limit: 100,
        offset: 0,
        severity_totals: counts,
      }),
    );
    expect(html).not.toMatch(RAW_KEY);
    const done = button(html, i18n.t("deleteScan.label", { domain: "example.com" }));
    const running = button(html, i18n.t("deleteScan.label", { domain: "run.example.com" }));
    expect(done).not.toBe("");
    expect(done).not.toContain(`disabled=""`);
    expect(running).toContain(`disabled=""`);
  });

  it("has a delete button on a finished scan's page only", async () => {
    await i18n.changeLanguage(language);
    const detail = (status: InvestigationDetail["status"]) =>
      ({
        ...base,
        status,
        collectors: [],
        grades: [],
        severity_counts: counts,
        changed_limits: [],
        tier2: null,
      }) as unknown as InvestigationDetail;
    const page = (status: InvestigationDetail["status"]) =>
      render(InvestigationLayout, "/investigations/:id", `/investigations/${ID}`, (client) =>
        client.setQueryData(["investigation", ID], detail(status)),
      );
    expect(page("done")).toContain(i18n.t("deleteScan.button"));
    expect(page("stopped")).toContain(i18n.t("deleteScan.button"));
    expect(page("running")).not.toContain(i18n.t("deleteScan.button"));
  });
});

describe("delete API", () => {
  it("accepts an empty 204 answer and reports a running scan", async () => {
    const fetch = vi.fn().mockResolvedValueOnce(new Response(null, { status: 204 }));
    vi.stubGlobal("fetch", fetch);
    await expect(api.deleteInvestigation(ID)).resolves.toBeUndefined();
    expect(fetch).toHaveBeenCalledWith(`/api/investigations/${ID}`, { method: "DELETE" });

    fetch.mockResolvedValueOnce(
      new Response(JSON.stringify({ detail: { code: "investigation_running" } }), { status: 409 }),
    );
    const error = await api.deleteInvestigation(ID).catch((cause: unknown) => cause);
    expect(error).toBeInstanceOf(ApiError);
    expect((error as ApiError).code).toBe("investigation_running");
  });
});
