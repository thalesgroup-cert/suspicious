import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen } from "@testing-library/react";
import { Route, Routes } from "react-router";
import { renderWithProviders, mockMe } from "@/test/utils";
import { permissionsFor } from "@/test/permissions";

vi.mock("@/api/auth", () => ({
  getMe: vi.fn(),
  login: vi.fn(),
  logout: vi.fn(),
  hydrateColorsAfterSso: vi.fn(),
  hydrateAppearanceFromMe: vi.fn(),
}));

import { getMe } from "@/api/auth";
import ProtectedRoute from "@/app/ProtectedRoute";
import WorkflowsPage from "../WorkflowsPage";

const app = (
  <Routes>
    <Route path="/" element={<div>home page</div>} />
    <Route
      path="/workflows"
      element={<ProtectedRoute requirePerm="manage_workflows"><WorkflowsPage /></ProtectedRoute>}
    />
  </Routes>
);

describe("WorkflowsPage access", () => {
  beforeEach(() => vi.clearAllMocks());

  it("sends someone without manage_workflows home", async () => {
    vi.mocked(getMe).mockResolvedValue({ ...mockMe, groups: ["CISO"], permissions: permissionsFor(["CISO"]) } as never);
    renderWithProviders(app, { initialPath: "/workflows" });
    expect(await screen.findByText("home page")).toBeInTheDocument();
  });

  it("shows the page to CERT", async () => {
    vi.mocked(getMe).mockResolvedValue(mockMe as never);
    renderWithProviders(app, { initialPath: "/workflows" });
    expect(await screen.findByRole("heading", { name: "Workflows" })).toBeInTheDocument();
  });
});
