import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { page } from "@vitest/browser/context";
import { renderWithProviders } from "@/test/utils";
import { fixtureMe } from "@/test/fixtures";

vi.mock("@/api/auth", () => ({
  getMe: vi.fn(), hydrateColorsAfterSso: vi.fn(), hydrateAppearanceFromMe: vi.fn(), logout: vi.fn(),
}));

vi.mock("@/features/profile/api", () => ({
  getProfile: vi.fn().mockResolvedValue({ sidebar_pinned: false }),
  updatePreferences: vi.fn().mockResolvedValue({}),
}));

import { getMe } from "@/api/auth";
import AppLayout from "../AppLayout";

describe("AppLayout sidebar", () => {
  beforeEach(() => {
    localStorage.clear();
    vi.mocked(getMe).mockResolvedValue(fixtureMe);
  });
  afterEach(() => page.viewport(414, 896)); // the runner's default

  it("keeps every item at the same height when the slim rail opens", async () => {
    await page.viewport(1400, 900);
    renderWithProviders(<AppLayout />, { initialPath: "/dashboard" });
    await screen.findByRole("link", { name: "Investigation" }, { timeout: 5000 });
    await new Promise((r) => setTimeout(r, 500));
    const tops = () => [
      ...screen.getAllByRole("link"),
      screen.getByRole("button", { name: "Logout" }),
      screen.getByRole("button", { name: "Help" }),
    ].map((el) => `${el.getAttribute("aria-label")} ${Math.round(el.getBoundingClientRect().top + el.getBoundingClientRect().height / 2)}`);
    const rail = screen.getByRole("complementary", { name: "Sidebar navigation" });
    const width = () => Math.round(rail.getBoundingClientRect().width);
    // The runner's pointer may rest on the rail, so close it before measuring.
    await userEvent.unhover(rail);
    await new Promise((r) => setTimeout(r, 600));
    expect(width()).toBeLessThan(100);
    const slim = tops();
    await userEvent.hover(rail);
    await new Promise((r) => setTimeout(r, 600));
    expect(width()).toBeGreaterThan(200);
    expect(tops()).toEqual(slim);
  });
});
