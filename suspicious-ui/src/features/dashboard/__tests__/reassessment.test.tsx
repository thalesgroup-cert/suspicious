import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen, within } from "@testing-library/react";
import { api } from "@/api/client";
import { renderWithProviders } from "@/test/utils";
import { getDashboardSummary } from "../api";
import { DEFAULT_LAYOUTS, PANEL_KEYS } from "../layout";
import ReassessmentPanel from "../components/ReassessmentPanel";

vi.mock("@/api/client", () => ({ api: { get: vi.fn() } }));

const found = {
  rechecked: 12,
  would_change: 3,
  escalated: 2,
  recent: [
    { case_id: 559, at: "2026-12-06T22:14:17Z", previous: "Safe", now: "Dangerous" },
    { case_id: 560, at: "2026-12-06T22:10:00Z", previous: "", now: "Suspicious" },
  ],
};

describe("ReassessmentPanel", () => {
  it("shows how many cases were looked at again, would change and were raised", () => {
    renderWithProviders(<ReassessmentPanel reassessment={found} />, { routePath: "/", initialPath: "/" });
    expect(within(screen.getByRole("region", { name: "Analysed again" })).getByText("12")).toBeInTheDocument();
    expect(within(screen.getByRole("region", { name: "Found a different verdict" })).getByText("3")).toBeInTheDocument();
    expect(within(screen.getByRole("region", { name: "Verdict raised" })).getByText("2")).toBeInTheDocument();
  });

  it("lists the raised cases with a link to each and the verdict before when it is known", () => {
    renderWithProviders(<ReassessmentPanel reassessment={found} />, { routePath: "/", initialPath: "/" });
    const first = screen.getByRole("link", { name: "Case #559" });
    expect(first).toHaveAttribute("href", "/submissions?q=559&open=559");
    expect(screen.getByText(/Safe to Dangerous/)).toBeInTheDocument();
    expect(screen.getByText(/: Suspicious$/)).toBeInTheDocument();
  });

  it("says so when nothing was raised", () => {
    renderWithProviders(
      <ReassessmentPanel reassessment={{ rechecked: 4, would_change: 0, escalated: 0, recent: [] }} />,
      { routePath: "/", initialPath: "/" },
    );
    expect(screen.getByText("The first verdicts held")).toBeInTheDocument();
    expect(screen.getByText("Nothing yet")).toBeInTheDocument();
  });
});

describe("reassessment in the summary", () => {
  beforeEach(() => vi.mocked(api.get).mockReset());

  it("reads the block and drops entries without a case id", async () => {
    vi.mocked(api.get).mockResolvedValue({
      data: { reassessment: { ...found, recent: [...found.recent, { at: "x" }, null] } },
    });
    const summary = await getDashboardSummary({ month: 12, year: 2026 });
    expect(summary.reassessment.rechecked).toBe(12);
    expect(summary.reassessment.recent.map((r) => r.case_id)).toEqual([559, 560]);
  });

  it("is empty when the server does not send it (an older backend)", async () => {
    vi.mocked(api.get).mockResolvedValue({ data: {} });
    const summary = await getDashboardSummary({ month: 12, year: 2026 });
    expect(summary.reassessment).toEqual({ rechecked: 0, would_change: 0, escalated: 0, recent: [] });
  });

  it("has a place in every default layout", () => {
    for (const layout of Object.values(DEFAULT_LAYOUTS)) {
      expect(layout!.some((l) => l.i === PANEL_KEYS.REASSESSMENT)).toBe(true);
    }
  });
});
