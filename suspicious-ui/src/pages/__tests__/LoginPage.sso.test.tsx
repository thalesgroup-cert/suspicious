import { describe, it, expect, vi } from "vitest";
import { screen } from "@testing-library/react";
import { renderWithProviders } from "@/test/utils";

vi.mock("@/api/auth", () => ({
  getMe: vi.fn().mockRejectedValue(new Error("401")),
  login: vi.fn(), logout: vi.fn(), hydrateColorsAfterSso: vi.fn(), hydrateAppearanceFromMe: vi.fn(),
}));
vi.mock("@/api/sso", () => ({ getSsoStatus: vi.fn() }));

import { getSsoStatus } from "@/api/sso";
import LoginPage from "@/pages/LoginPage";

const open = () => renderWithProviders(<LoginPage />, { initialPath: "/login" });
const sso = { name: "Continue with SSO" };

describe("LoginPage single sign-on", () => {
  it("offers it when it is set up", async () => {
    vi.mocked(getSsoStatus).mockResolvedValue({ enabled: true });
    open();
    expect(await screen.findByRole("button", sso)).toBeInTheDocument();
  });

  it("does not offer it otherwise, and keeps the password sign-in", async () => {
    vi.mocked(getSsoStatus).mockResolvedValue({ enabled: false });
    open();
    expect(await screen.findByRole("button", { name: /username and password/i })).toBeInTheDocument();
    expect(screen.queryByRole("button", sso)).not.toBeInTheDocument();
  });
});
