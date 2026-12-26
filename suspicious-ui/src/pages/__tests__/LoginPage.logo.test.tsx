import { describe, it, expect, vi } from "vitest";
import { fireEvent, screen } from "@testing-library/react";
import { renderWithProviders } from "@/test/utils";

vi.mock("@/api/sso", () => ({ getSsoStatus: vi.fn().mockResolvedValue({ enabled: false }) }));
vi.mock("@/api/auth", () => ({
  getMe: vi.fn().mockRejectedValue(new Error("no session")),
  login: vi.fn(),
  logout: vi.fn(),
  hydrateColorsAfterSso: vi.fn(),
  hydrateAppearanceFromMe: vi.fn(),
}));
vi.mock("@/features/login/config", async (orig) => ({
  ...(await orig<typeof import("@/features/login/config")>()),
  COMPANY_NAME: "Example Co",
  COMPANY_LOGO_URL: "/missing-logo.png",
  COMPANY_LOGO_BASE64: undefined,
}));

import LoginPage from "@/pages/LoginPage";

describe("LoginPage company logo", () => {
  it("shows no broken image when the logo does not load", async () => {
    renderWithProviders(<LoginPage />, { initialPath: "/login" });
    const logo = await screen.findByRole("img", { name: "Example Co" });
    fireEvent.error(logo);
    expect(screen.queryByRole("img", { name: "Example Co" })).toBeNull();
  });

  it("sets its own browser title", async () => {
    renderWithProviders(<LoginPage />, { initialPath: "/login" });
    await screen.findByRole("img", { name: "Example Co" });
    expect(document.title).toBe("Sign in · Suspicious");
  });
});
