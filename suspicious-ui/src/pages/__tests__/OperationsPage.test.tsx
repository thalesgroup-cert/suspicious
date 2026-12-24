import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen, within } from "@testing-library/react";
import { Route, Routes } from "react-router";
import { renderWithProviders, mockMe } from "@/test/utils";
import { permissionsFor } from "@/test/permissions";

vi.mock("@/api/auth", () => ({
  getMe: vi.fn(), login: vi.fn(), logout: vi.fn(), hydrateColorsAfterSso: vi.fn(), hydrateAppearanceFromMe: vi.fn(),
}));
vi.mock("@/features/operations/api", () => ({ getAnalyzerHealth: vi.fn() }));

import { getMe } from "@/api/auth";
import { getAnalyzerHealth } from "@/features/operations/api";
import ProtectedRoute from "@/app/ProtectedRoute";
import OperationsPage from "../OperationsPage";

const app = (
  <Routes>
    <Route path="/" element={<div>home page</div>} />
    <Route path="/operations" element={<ProtectedRoute requirePerm="manage_settings"><OperationsPage /></ProtectedRoute>} />
  </Routes>
);

const analyzer = (over: object) => ({
  id: 1, name: "VT", source: "cortex", is_active: true, jobs_24h: 0, failed_24h: 0, timed_out_24h: 0, jobs_7d: 0, failed_7d: 0, timed_out_7d: 0,
  pending: 0, oldest_pending_at: null, last_success_at: null, last_failure_at: null, ...over,
});
const health = (over: object = {}) => ({
  generated_at: "2026-12-24T12:00:00Z",
  analyzers: [
    analyzer({ id: 1, name: "VirusTotal", jobs_24h: 20, failed_24h: 8, jobs_7d: 100, failed_7d: 12, pending: 2,
      oldest_pending_at: "2026-12-24T09:00:00Z", last_success_at: "2026-12-24T11:00:00Z" }),
    analyzer({ id: 2, name: "Yara", jobs_24h: 3, failed_24h: 3, jobs_7d: 3, failed_7d: 3 }),
    analyzer({ id: 3, name: "Quiet", is_active: false }),
  ],
  failures: [{ case_id: 321, analyzer: "VirusTotal", status: "Failure", created_at: "2026-12-24T10:00:00Z", completed_at: "2026-12-24T10:05:00Z" }],
  ...over,
});

const rowOf = async (name: string) =>
  within(await screen.findByRole("table", { name: "Analyzer health" })).getByText(name).closest("tr")!;

describe("OperationsPage", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(getMe).mockResolvedValue(mockMe as never);
    vi.mocked(getAnalyzerHealth).mockResolvedValue(health() as never);
  });

  it("sends someone without manage_settings home", async () => {
    vi.mocked(getMe).mockResolvedValue({ ...mockMe, groups: ["CISO"], permissions: permissionsFor(["CISO"]) } as never);
    renderWithProviders(app, { initialPath: "/operations" });
    expect(await screen.findByText("home page")).toBeInTheDocument();
  });

  it("lists each analyzer with failed over total for 24 hours and 7 days", async () => {
    renderWithProviders(app, { initialPath: "/operations" });
    const row = await rowOf("VirusTotal");
    expect(within(row).getByText("8 / 20")).toBeInTheDocument();
    expect(within(row).getByText("12 / 100")).toBeInTheDocument();
  });

  it("flags a high failure rate and leaves a thin sample alone", async () => {
    renderWithProviders(app, { initialPath: "/operations" });
    const vt = await rowOf("VirusTotal");
    expect(within(vt).getByText("40% failing")).toBeInTheDocument();
    const yara = await rowOf("Yara");
    expect(within(yara).queryByText(/failing/)).toBeNull(); // 3 jobs: too few to call it
  });

  it("shows pending jobs with the age of the oldest, and marks a switched-off analyzer", async () => {
    renderWithProviders(app, { initialPath: "/operations" });
    const vt = await rowOf("VirusTotal");
    expect(within(vt).getByText(/2 pending/)).toBeInTheDocument();
    expect(within(vt).getByText(/oldest 3 h/)).toBeInTheDocument();
    expect(within(await rowOf("Quiet")).getByText("Off")).toBeInTheDocument();
  });

  it("links each recent failure to its case", async () => {
    renderWithProviders(app, { initialPath: "/operations" });
    const link = await screen.findByRole("link", { name: "Open case 321" });
    expect(link).toHaveAttribute("href", "/investigation?open=321");
  });

  it("names the analyzer in a row header, for a screen reader", async () => {
    renderWithProviders(app, { initialPath: "/operations" });
    expect(await screen.findByRole("rowheader", { name: /VirusTotal/ })).toBeInTheDocument();
  });

  it("says so when no analyzer is configured", async () => {
    vi.mocked(getAnalyzerHealth).mockResolvedValue(health({ analyzers: [] }) as never);
    renderWithProviders(app, { initialPath: "/operations" });
    expect(await screen.findByText("No analyzers are configured.")).toBeInTheDocument();
  });

  it("says never for an analyzer with no success or failure on record", async () => {
    renderWithProviders(app, { initialPath: "/operations" });
    const quiet = await rowOf("Quiet");
    expect(within(quiet).getAllByText("never")).toHaveLength(2);
  });

  it("does not call an analyzer failing for jobs the system gave up waiting for", async () => {
    vi.mocked(getAnalyzerHealth).mockResolvedValue(health({
      analyzers: [analyzer({ name: "Slow", jobs_24h: 10, failed_24h: 6, timed_out_24h: 6 })],
    }) as never);
    renderWithProviders(app, { initialPath: "/operations" });
    const row = await rowOf("Slow");
    expect(within(row).getByText("6 / 10")).toBeInTheDocument();
    expect(within(row).getByText("6 timed out")).toBeInTheDocument();
    expect(within(row).queryByText(/failing/)).toBeNull();
  });

  it("says why each failure in the list happened", async () => {
    const f = { analyzer: "VirusTotal", status: "Failure", created_at: "2026-12-24T08:00:00Z", completed_at: "2026-12-24T10:05:00Z" };
    vi.mocked(getAnalyzerHealth).mockResolvedValue(health({
      failures: [{ ...f, case_id: 1, timed_out: true }, { ...f, case_id: 2, timed_out: false }],
    }) as never);
    renderWithProviders(app, { initialPath: "/operations" });
    const table = await screen.findByRole("table", { name: "Latest failed analyses" });
    expect(within(table).getByText("Gave up waiting")).toBeInTheDocument();
    expect(within(table).getByText("Error")).toBeInTheDocument();
  });

  it("says so when nothing failed", async () => {
    vi.mocked(getAnalyzerHealth).mockResolvedValue(health({ failures: [] }) as never);
    renderWithProviders(app, { initialPath: "/operations" });
    expect(await screen.findByText("No failed analyses in the last 7 days.")).toBeInTheDocument();
  });

  it("shows an error when the numbers cannot be loaded", async () => {
    vi.mocked(getAnalyzerHealth).mockRejectedValue(new Error("boom"));
    renderWithProviders(app, { initialPath: "/operations" });
    expect(await screen.findByText("Could not load the analyzer health.")).toBeInTheDocument();
  });
});
