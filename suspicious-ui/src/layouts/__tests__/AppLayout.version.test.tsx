import { themes } from "@/styles/themes";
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

  it("is not drawn in the disabled colour, which is too faint to read", async () => {
    vi.mocked(getMe).mockResolvedValue({ ...fixtureMe, version: "dev" });
    renderWithProviders(<AppLayout />);
    const label = await screen.findByTestId("app-version", undefined, { timeout: 5000 });
    const probe = document.body.appendChild(document.createElement("i"));
    probe.style.color = themes.light.palette.text.secondary;
    expect(getComputedStyle(label).color).toBe(getComputedStyle(probe).color);
    probe.remove();
  });

  it("shows nothing when the server sends no version", async () => {
    vi.mocked(getMe).mockResolvedValue(fixtureMe);
    renderWithProviders(<AppLayout />, { initialPath: "/dashboard" });
    await screen.findByRole("button", { name: "Logout" }, { timeout: 5000 });
    expect(screen.queryByTestId("app-version")).toBeNull();
  });

  it("sets the browser title from the page", async () => {
    vi.mocked(getMe).mockResolvedValue({ ...fixtureMe, version: "v1.10.0" });
    renderWithProviders(<AppLayout />, { initialPath: "/submissions" });
    await screen.findByTestId("app-version", undefined, { timeout: 5000 });
    expect(document.title).toBe("My submissions · Suspicious");
  });

  it("starts with a skip link that moves focus to the main content", async () => {
    vi.mocked(getMe).mockResolvedValue({ ...fixtureMe, version: "v1.10.0" });
    renderWithProviders(<AppLayout />, { initialPath: "/dashboard" });
    await screen.findByTestId("app-version", undefined, { timeout: 5000 });
    const skip = screen.getByRole("link", { name: "Skip to main content" });
    const first = document.querySelector<HTMLElement>("a[href], button, [tabindex='0']");
    expect(first).toBe(skip);
    skip.click();
    expect(screen.getByRole("main")).toHaveFocus();
  });
});
