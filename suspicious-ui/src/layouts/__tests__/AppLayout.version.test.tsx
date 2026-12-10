import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { screen } from "@testing-library/react";
import { renderWithProviders } from "@/test/utils";
import { fixtureMe } from "@/test/fixtures";

vi.mock("@/api/auth", () => ({
  getMe: vi.fn(),
  hydrateColorsAfterSso: vi.fn(),
  hydrateAppearanceFromMe: vi.fn(),
  logout: vi.fn(),
}));

import { getMe } from "@/api/auth";
import AppLayout from "../AppLayout";

describe("AppLayout version", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.stubGlobal("matchMedia", (query: string) => ({
      matches: query.includes("min-width"),
      media: query,
      addEventListener: () => {},
      removeEventListener: () => {},
      addListener: () => {},
      removeListener: () => {},
      onchange: null,
      dispatchEvent: () => false,
    }));
  });
  afterEach(() => vi.unstubAllGlobals());

  it("shows the release the server reports", async () => {
    vi.mocked(getMe).mockResolvedValue({ ...fixtureMe, version: "v1.10.0" });
    renderWithProviders(<AppLayout />, { initialPath: "/dashboard" });
    const label = await screen.findByTestId("app-version", undefined, { timeout: 5000 });
    expect(label.getAttribute("title")).toBe("Suspicious v1.10.0");
    expect(label.textContent).toMatch(/1\.10\.0/);
  });

  it("shows nothing when the server sends no version", async () => {
    vi.mocked(getMe).mockResolvedValue(fixtureMe);
    renderWithProviders(<AppLayout />, { initialPath: "/dashboard" });
    await screen.findByRole("button", { name: "Logout" }, { timeout: 5000 });
    expect(screen.queryByTestId("app-version")).toBeNull();
  });
});
