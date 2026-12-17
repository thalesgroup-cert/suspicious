import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes } from "react-router";
import { renderWithProviders, mockMe } from "@/test/utils";

vi.mock("@/api/auth", () => ({
  getMe: vi.fn(),
  login: vi.fn(),
  logout: vi.fn(),
  hydrateColorsAfterSso: vi.fn(),
  hydrateAppearanceFromMe: vi.fn(),
}));
vi.mock("@/features/workflows/api", async (original) => ({
  ...(await original<typeof import("@/features/workflows/api")>()),
  getWorkflow: vi.fn(),
  getBlocks: vi.fn(),
  listWorkflows: vi.fn(),
  createWorkflow: vi.fn(),
  saveDraft: vi.fn(),
  publish: vi.fn(),
  chooseWorkflow: vi.fn(),
  getVersion: vi.fn(),
  tryWorkflow: vi.fn(),
}));

import { getMe } from "@/api/auth";
import * as api from "@/features/workflows/api";
import type { Definition } from "@/features/workflows/model";
import WorkflowEditorPage from "../WorkflowEditorPage";

export const catalog = {
  checks: [
    { key: "base.lists", label: "Lists", layer: "base", outputs: { deny_listed: "bool" } },
    { key: "base.headers", label: "Headers", layer: "base", outputs: { spf_fail: "bool" } },
  ],
  operators: ["is", "is_not", "at_least", "at_most", "contains"],
  overs: ["any", "all", "count"],
  joins: ["all", "any"],
  check_ways: ["done", "no_data", "failed"],
  max_blocks: 60,
};

export const definition = (): Definition => ({
  blocks: { start: { type: "start" }, lists: { type: "check", check: "base.lists" }, end: { type: "end" } },
  links: [{ from: "start", way: "next", to: "lists" }, { from: "lists", way: "done", to: "end" }],
});

export const detail = (over: object = {}) => ({
  id: 5, name: "Mine", subject: "mail", shipped: false, running: false, number: null, published_by: null,
  published_at: null, revision: 1, draft: definition(), draft_by: "ann", draft_at: "2026-12-16T10:00:00Z",
  problems: [], versions: [], ...over,
});

const shell = (
  <Routes>
    <Route path="/workflows" element={<div>the list</div>} />
    <Route path="/workflows/:id" element={<WorkflowEditorPage />} />
  </Routes>
);

export const open = () => renderWithProviders(shell, { initialPath: "/workflows/5" });
export const stepNames = async () => {
  const list = await screen.findByRole("list", { name: "Steps" });
  return within(list).getAllByRole("button").map((b) => (b.textContent ?? "").replace(/(Check|Decision|Required).*$/, "").trim());
};

describe("WorkflowEditorPage steps", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(getMe).mockResolvedValue(mockMe as never);
    vi.mocked(api.getBlocks).mockResolvedValue(catalog as never);
    vi.mocked(api.getWorkflow).mockResolvedValue(detail() as never);
    vi.mocked(api.listWorkflows).mockResolvedValue({ mode: "compare", workflows: [] } as never);
  });

  it("lists the steps in flow order by label", async () => {
    open();
    expect(await stepNames()).toEqual(["Start", "Lists", "End"]);
  });

  it("adds a check after a way and selects the new step", async () => {
    open();
    await userEvent.click((await screen.findAllByRole("button", { name: /^Lists/ }))[0]);
    await userEvent.click(screen.getByRole("button", { name: "Add a check after done" }));
    await userEvent.click(await screen.findByRole("menuitem", { name: "Headers" }));
    expect(await stepNames()).toEqual(["Start", "Lists", "Headers", "End"]);
    const added = within(screen.getByRole("list", { name: "Steps" })).getByRole("button", { name: /^Headers/ });
    expect(added).toHaveAttribute("aria-current", "step");
  });

  it("removes a step and keeps the steps around it linked", async () => {
    open();
    await userEvent.click((await screen.findAllByRole("button", { name: /^Lists/ }))[0]);
    await userEvent.click(screen.getByRole("button", { name: "Remove step" }));
    expect(await stepNames()).toEqual(["Start", "End"]);
    await userEvent.click(within(screen.getByRole("list", { name: "Steps" })).getByRole("button", { name: /^Start/ }));
    expect(screen.getByRole("combobox", { name: "When next, go to" })).toHaveValue("");
  });

  it("changes where a way goes", async () => {
    vi.mocked(api.getWorkflow).mockResolvedValue(detail({
      draft: { ...definition(), blocks: { ...definition().blocks, headers: { type: "check", check: "base.headers" } } },
    }) as never);
    open();
    await userEvent.click((await screen.findAllByRole("button", { name: /^Lists/ }))[0]);
    await userEvent.selectOptions(screen.getByRole("combobox", { name: "When done, go to" }), "headers");
    await userEvent.click(within(screen.getByRole("list", { name: "Steps" })).getByRole("button", { name: /^Headers/ }));
    expect(await stepNames()).toEqual(["Start", "Lists", "Headers", "End"]);
  });

  it("opens a shipped workflow read only, with a way to copy it", async () => {
    vi.mocked(api.getWorkflow).mockResolvedValue(detail({ name: "Starter mail", shipped: true }) as never);
    open();
    await userEvent.click((await screen.findAllByRole("button", { name: /^Lists/ }))[0]);
    expect(screen.queryByRole("button", { name: "Remove step" })).toBeNull();
    expect(screen.queryByRole("button", { name: /Add a check/ })).toBeNull();
    expect(screen.getByRole("button", { name: "Copy to edit" })).toBeInTheDocument();
  });

  it("says when the workflow does not exist", async () => {
    vi.mocked(api.getWorkflow).mockRejectedValue({ isAxiosError: true, response: { status: 404, data: {} } });
    open();
    expect(await screen.findByText("Workflow not found")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Back to the workflows" })).toHaveAttribute("href", "/workflows");
  });
});

describe("WorkflowEditorPage decisions", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(getMe).mockResolvedValue(mockMe as never);
    vi.mocked(api.getBlocks).mockResolvedValue(catalog as never);
    vi.mocked(api.getWorkflow).mockResolvedValue(detail() as never);
    vi.mocked(api.listWorkflows).mockResolvedValue({ mode: "compare", workflows: [] } as never);
  });

  it("adds a decision after a way and edits a condition on it", async () => {
    open();
    await userEvent.click((await screen.findAllByRole("button", { name: /^Lists/ }))[0]);
    await userEvent.click(screen.getByRole("button", { name: "Add a decision after done" }));
    const steps = await screen.findByRole("list", { name: "Steps" });
    expect(within(steps).getByRole("button", { name: /^Decision/ })).toHaveAttribute("aria-current", "step");
    await userEvent.click(screen.getByRole("button", { name: "Add condition" }));
    expect(screen.getByLabelText("Reads")).toHaveValue("lists.deny_listed");
    expect(screen.getByLabelText("When yes, go to")).toBeInTheDocument();
    expect(screen.getByLabelText("When otherwise, go to")).toBeInTheDocument();
  });
});
