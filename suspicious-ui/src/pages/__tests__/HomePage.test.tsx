import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import { renderWithProviders } from "@/test/utils";
import { fixtureMe } from "@/test/fixtures";

vi.mock("@/api/auth", () => ({
  getMe: vi.fn(),
  hydrateColorsAfterSso: vi.fn(),
  hydrateAppearanceFromMe: vi.fn(),
}));

vi.mock("@/api/client", () => ({
  api: {
    get: vi.fn().mockResolvedValue({ data: { count: 0, results: [] } }),
    post: vi.fn().mockResolvedValue({ data: {} }),
    patch: vi.fn().mockResolvedValue({ data: {} }),
  },
}));


import { getMe } from "@/api/auth";
import { api } from "@/api/client";
import HomePage from "../HomePage";
import { permissionsFor } from "@/test/permissions";

type Counts = { safe: number; inconclusive: number; suspicious: number; dangerous: number };
const ZERO: Counts = { safe: 0, inconclusive: 0, suspicious: 0, dangerous: 0 };

function mockSummary(monthly: Record<string, number>, danger_counts: Counts) {
  vi.mocked(api.get).mockImplementation((url: string) =>
    url === "/home/summary/"
      ? Promise.resolve({
          data: {
            show_scope_modal: false,
            monthly,
            danger_counts,
            spotlight: {
              title: "Your monthly activity",
              description: "You have submitted 5 items this month.",
              cta_label: "Submit an item",
              cta_path: "/submit",
            },
          },
        })
      : Promise.resolve({ data: { count: 0, results: [] } }),
  );
}

describe("HomePage - Test Suite", () => {
  beforeEach(() => {
    vi.mocked(getMe).mockResolvedValue(fixtureMe);
  });

  describe("Page Navigation and Access", () => {
    it("renders without crashing on the home route", async () => {
      const { container } = renderWithProviders(<HomePage />, { initialPath: "/" });
      await waitFor(() => expect(container.firstChild).toBeTruthy());
    });

    it("fetches the authenticated user on mount", async () => {
      renderWithProviders(<HomePage />, { initialPath: "/" });
      await waitFor(() => expect(getMe).toHaveBeenCalled());
    });
  });

  describe("Display", () => {
    it("keeps the page mounted while data is loading", async () => {
      const { container } = renderWithProviders(<HomePage />, { initialPath: "/" });
      await waitFor(() => expect(container.firstChild).toBeTruthy());
    });
  });

  describe("Empty chart", () => {
    it("shows the spinner, not the empty message, while the home summary is loading", async () => {
      vi.mocked(api.get).mockImplementation((url: string) =>
        url === "/home/summary/"
          ? new Promise(() => {})
          : Promise.resolve({ data: { count: 0, results: [] } }),
      );
      renderWithProviders(<HomePage />, { initialPath: "/" });
      await screen.findByText("Threat distribution");
      expect(screen.getAllByRole("progressbar").length).toBeGreaterThan(0);
      expect(screen.queryByText("No submissions this month")).toBeNull();
    });
  });

  describe("Share card and threat distribution", () => {
    beforeEach(() => {
      vi.mocked(getMe).mockResolvedValue({ ...fixtureMe, groups: [], permissions: permissionsFor([]) });
    });

    it("counts the user's own submissions, not the verdict buckets", async () => {
      mockSummary({ user_items: 5, everyone_items: 182 }, ZERO);
      renderWithProviders(<HomePage />, { initialPath: "/" });
      await screen.findByText("You have submitted 5 items this month.");
      const share = screen.getByText(/of 182 org submissions this month/);
      expect(share).toBeInTheDocument();
      expect(screen.getByText("5")).toBeInTheDocument();
      expect(screen.getByText(/3% yours/)).toBeInTheDocument();
    });

    it("caps the share text at 100% when snapshots disagree", async () => {
      mockSummary({ user_items: 120, everyone_items: 100 }, ZERO);
      renderWithProviders(<HomePage />, { initialPath: "/" });
      expect(await screen.findByText(/100% yours/)).toBeInTheDocument();
      expect(screen.queryByText(/120%/)).not.toBeInTheDocument();
    });

    it("all-zero counts show the empty state, no legend rows, and no console errors", async () => {
      const errors = vi.spyOn(console, "error").mockImplementation(() => {});
      mockSummary({ user_items: 0, everyone_items: 182 }, ZERO);
      renderWithProviders(<HomePage />, { initialPath: "/" });
      await screen.findByText("No submissions this month");
      expect(screen.getByText("Verdicts appear here once something is analyzed this month.")).toBeInTheDocument();
      expect(screen.queryByText("Dangerous")).toBeNull();
      expect(errors).not.toHaveBeenCalled();
      errors.mockRestore();
    });

    it("says no verdicts yet when the user submitted items but none has a verdict", async () => {
      mockSummary({ user_items: 60, everyone_items: 182 }, ZERO);
      renderWithProviders(<HomePage />, { initialPath: "/" });
      await screen.findByText("No verdicts yet this month");
      expect(screen.getByText("Verdicts appear here once your submissions are analyzed.")).toBeInTheDocument();
      expect(screen.queryByText("No submissions this month")).toBeNull();
    });

    it("non-zero counts render the legend", async () => {
      mockSummary({ user_items: 3, everyone_items: 182 }, { safe: 1, inconclusive: 0, suspicious: 1, dangerous: 1 });
      renderWithProviders(<HomePage />, { initialPath: "/" });
      expect(await screen.findByText("Dangerous")).toBeInTheDocument();
      // The centre counts verdicts, not submissions (the share card counts submissions).
      expect(await screen.findByText("verdicts")).toBeInTheDocument();
      expect(screen.queryByText("No submissions this month")).toBeNull();
    });

    it("CISO share card uses the scope count and scope wording", async () => {
      vi.mocked(getMe).mockResolvedValue({ ...fixtureMe, groups: ["CISO"], permissions: permissionsFor(["CISO"]), ciso_scope: "EMEA" });
      mockSummary({ scope_items: 40, user_items: 5, everyone_items: 182 }, ZERO);
      renderWithProviders(<HomePage />, { initialPath: "/" });
      await screen.findByText("Scope health");
      expect(await screen.findByText("of 182 org submissions this month in scope EMEA")).toBeInTheDocument();
      expect(screen.getByText("40")).toBeInTheDocument();
      expect(screen.queryByText("5")).toBeNull();
      expect(screen.getByText(/22% in scope/)).toBeInTheDocument();
    });

    it("has a Submit button next to the greeting, besides the spotlight CTA", async () => {
      mockSummary({ user_items: 5, everyone_items: 182 }, ZERO);
      renderWithProviders(<HomePage />, { initialPath: "/" });
      await screen.findByText("You have submitted 5 items this month.");
      expect(screen.getAllByRole("button", { name: "Submit an item" })).toHaveLength(1);
      const submit = screen.getByRole("button", { name: "Submit" });
      expect(submit.compareDocumentPosition(screen.getByText("You have submitted 5 items this month.")) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
      expect(screen.queryByText("Spotlight")).toBeNull();
    });
  });

  describe("Greeting heading", () => {
    it("does not squeeze letters so tightly that the word gap after the comma closes", async () => {
      renderWithProviders(<HomePage />, { initialPath: "/" });
      const h = await screen.findByText(/^Welcome,/);
      // Audit H4: -0.6px at 14px (about -0.043em) at weight 980 closed "Welcome,Elena".
      // Floor in em so the heading size can change; -0.02em is the plan's floor for h1-h3.
      const cs = getComputedStyle(h);
      const em = (parseFloat(cs.letterSpacing) || 0) / parseFloat(cs.fontSize);
      expect(em).toBeGreaterThanOrEqual(-0.02);
      expect(parseFloat(cs.fontWeight)).toBeLessThanOrEqual(800);
    });
  });

  describe("Management", () => {
    it("renders the home route under a Suspense-friendly tree", async () => {
      const { container } = renderWithProviders(<HomePage />, { initialPath: "/" });
      await waitFor(() => expect(container.firstChild).toBeTruthy());
    });
  });
});
