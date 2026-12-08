import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import { Routes, Route } from "react-router";
import { renderWithProviders, mockMe } from "@/test/utils";
import { permissionsFor } from "@/test/permissions";
import type { Permission } from "@/api/permissions";

// ---------------------------------------------------------------------------
// Module mocks (hoisted)
// ---------------------------------------------------------------------------

vi.mock("@/api/auth", () => ({
  getMe: vi.fn(),
}));

vi.mock("@/styles/components/PageLoader", () => ({
  default: () => <div data-testid="page-loader">loading</div>,
}));

import { getMe } from "@/api/auth";
import ProtectedRoute from "@/app/ProtectedRoute";

const mockGetMe = vi.mocked(getMe);

function ProtectedTree(props: { requirePerm?: Permission }) {
  return (
    <Routes>
      <Route path="/login" element={<div data-testid="login">login-page</div>} />
      <Route path="/" element={<div data-testid="home">home-page</div>} />
      <Route
        path="/secret"
        element={
          <ProtectedRoute requirePerm={props.requirePerm}>
            <div data-testid="secret">secret-page</div>
          </ProtectedRoute>
        }
      />
    </Routes>
  );
}

describe("ProtectedRoute", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("renders the loader while /me is in flight", async () => {
    mockGetMe.mockImplementation(() => new Promise(() => {}));

    renderWithProviders(<ProtectedTree />, { initialPath: "/secret" });

    expect(await screen.findByTestId("page-loader")).toBeInTheDocument();
    expect(screen.queryByTestId("secret")).not.toBeInTheDocument();
  });

  it("redirects to /login when /me rejects (unauthenticated)", async () => {
    mockGetMe.mockRejectedValue(new Error("401"));

    renderWithProviders(<ProtectedTree />, { initialPath: "/secret" });

    expect(await screen.findByTestId("login")).toBeInTheDocument();
    expect(screen.queryByTestId("secret")).not.toBeInTheDocument();
  });

  it("renders children once /me resolves", async () => {
    mockGetMe.mockResolvedValue({ ...mockMe });

    renderWithProviders(<ProtectedTree />, { initialPath: "/secret" });

    expect(await screen.findByTestId("secret")).toBeInTheDocument();
  });

  it("redirects to / when the user lacks the required permission", async () => {
    mockGetMe.mockResolvedValue({ ...mockMe, groups: ["Basic"], permissions: permissionsFor(["Basic"]) });

    renderWithProviders(
      <ProtectedTree requirePerm="manage_settings" />,
      { initialPath: "/secret" }
    );

    expect(await screen.findByTestId("home")).toBeInTheDocument();
    expect(screen.queryByTestId("secret")).not.toBeInTheDocument();
  });

  it("renders children when the user holds the required permission", async () => {
    mockGetMe.mockResolvedValue({ ...mockMe, groups: ["CERT"], permissions: permissionsFor(["CERT"]) });

    renderWithProviders(
      <ProtectedTree requirePerm="manage_settings" />,
      { initialPath: "/secret" }
    );

    await waitFor(() => {
      expect(screen.getByTestId("secret")).toBeInTheDocument();
    });
  });
});
