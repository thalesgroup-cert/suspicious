import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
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

vi.mock("@/features/workflows/api", async (original) => ({
  ...(await original<typeof import("@/features/workflows/api")>()),
  listWorkflows: vi.fn(),
  createWorkflow: vi.fn(),
}));

import { getMe } from "@/api/auth";
import { createWorkflow, listWorkflows } from "@/features/workflows/api";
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

const row = (over: object) => ({ subject: "mail", shipped: false, running: false, number: null,
  published_by: null, published_at: null, ...over });
const listing = (mode = "compare") => ({
  mode,
  workflows: [
    row({ id: 1, name: "Starter mail", shipped: true, running: true, number: 4, published_by: null, published_at: "2026-12-10T10:00:00Z" }),
    row({ id: 2, name: "Strict links", number: 2, published_by: "ann", published_at: "2026-12-16T09:30:00Z" }),
  ],
});

const shell = (
  <Routes>
    <Route path="/workflows" element={<WorkflowsPage />} />
    <Route path="/workflows/:id" element={<div>editor opened</div>} />
  </Routes>
);

describe("WorkflowsPage list", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(getMe).mockResolvedValue(mockMe as never);
    vi.mocked(listWorkflows).mockResolvedValue(listing() as never);
  });

  it("lists the workflows, marks the running one and says what the mode is", async () => {
    renderWithProviders(shell, { initialPath: "/workflows" });
    const table = await screen.findByRole("table");
    expect(within(table).getByRole("link", { name: "Starter mail" })).toHaveAttribute("href", "/workflows/1");
    expect(within(within(table).getByRole("row", { name: /Starter mail/ })).getByText("Running")).toBeInTheDocument();
    expect(within(within(table).getByRole("row", { name: /Strict links/ })).queryByText("Running")).toBeNull();
    expect(within(table).getByText(/ann/)).toBeInTheDocument();
    expect(screen.getByText(/Compare mode is on/)).toBeInTheDocument();
  });

  it("says nothing runs when the mode is off", async () => {
    vi.mocked(listWorkflows).mockResolvedValue(listing("off") as never);
    renderWithProviders(shell, { initialPath: "/workflows" });
    expect(await screen.findByText(/Compare mode is off/)).toBeInTheDocument();
  });

  it("creates a copy and opens the editor", async () => {
    vi.mocked(createWorkflow).mockResolvedValue({ id: 7 } as never);
    renderWithProviders(shell, { initialPath: "/workflows" });
    await userEvent.click(await screen.findByRole("button", { name: "New workflow" }));
    await userEvent.type(screen.getByRole("textbox", { name: "Name" }), "Mine");
    await userEvent.selectOptions(screen.getByRole("combobox", { name: "Copy of" }), "2");
    await userEvent.click(screen.getByRole("button", { name: "Create" }));
    expect(await screen.findByText("editor opened")).toBeInTheDocument();
    expect(createWorkflow).toHaveBeenCalledWith({ name: "Mine", copy_of: 2 });
  });

  it("keeps the dialog open and shows the server's reason when the name is refused", async () => {
    vi.mocked(createWorkflow).mockRejectedValue({
      isAxiosError: true, response: { status: 400, data: { detail: "A workflow of that name exists." } },
    });
    renderWithProviders(shell, { initialPath: "/workflows" });
    await userEvent.click(await screen.findByRole("button", { name: "New workflow" }));
    await userEvent.type(screen.getByRole("textbox", { name: "Name" }), "Strict links");
    await userEvent.click(screen.getByRole("button", { name: "Create" }));
    expect(await screen.findByText("A workflow of that name exists.")).toBeInTheDocument();
    expect(screen.getByRole("dialog")).toBeInTheDocument();
  });

  it("shows an error when the list cannot be loaded", async () => {
    vi.mocked(listWorkflows).mockRejectedValue(new Error("down"));
    renderWithProviders(shell, { initialPath: "/workflows" });
    expect(await screen.findByRole("alert")).toHaveTextContent("Could not load the workflows");
  });
});

describe("WorkflowsPage last edit", () => {
  it("says who last edited each workflow", async () => {
    vi.mocked(getMe).mockResolvedValue(mockMe as never);
    vi.mocked(listWorkflows).mockResolvedValue({
      mode: "compare", workflows: [row({ id: 2, name: "Strict links", edited_by: "bo", edited_at: "2026-12-17T09:30:00Z" })],
    } as never);
    renderWithProviders(app, { initialPath: "/workflows" });
    expect(await screen.findByRole("columnheader", { name: "Last edited" })).toBeInTheDocument();
    expect(screen.getByRole("row", { name: /Strict links/ })).toHaveTextContent(/bo · /);
  });
});

describe("WorkflowsPage description and archive", () => {
  it("shows descriptions and keeps archived workflows out of the way", async () => {
    const user = userEvent.setup();
    vi.mocked(getMe).mockResolvedValue(mockMe as never);
    vi.mocked(listWorkflows).mockResolvedValue({
      mode: "compare",
      workflows: [
        row({ id: 2, name: "Strict links", description: "Stricter on links", archived: false }),
        row({ id: 3, name: "Old idea", description: "", archived: true }),
      ],
    } as never);
    renderWithProviders(app, { initialPath: "/workflows" });
    expect(await screen.findByText("Stricter on links")).toBeInTheDocument();
    expect(screen.queryByText("Old idea")).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "New workflow" }));
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).queryByRole("option", { name: "Old idea" })).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await user.click(await screen.findByRole("checkbox", { name: "Show archived (1)" }));
    expect(screen.getByRole("row", { name: /Old idea/ })).toHaveTextContent("Archived");
  });
});
