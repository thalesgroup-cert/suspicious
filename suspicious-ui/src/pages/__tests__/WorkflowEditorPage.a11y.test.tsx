import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes } from "react-router";
import { renderWithProviders, mockMe } from "@/test/utils";

vi.mock("@/api/auth", () => ({
  getMe: vi.fn(),
  hydrateColorsAfterSso: vi.fn(),
  hydrateAppearanceFromMe: vi.fn(),
}));
vi.mock("@/features/workflows/api", async (original) => ({
  ...(await original<typeof import("@/features/workflows/api")>()),
  getWorkflow: vi.fn(),
  getBlocks: vi.fn(),
  listWorkflows: vi.fn(),
  saveDraft: vi.fn(),
}));

import { getMe } from "@/api/auth";
import * as api from "@/features/workflows/api";
import WorkflowEditorPage from "../WorkflowEditorPage";
import WorkflowsPage from "../WorkflowsPage";

const catalog = {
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
const workflow = {
  id: 5, name: "Mine", subject: "mail", shipped: false, running: false, number: 1, published_by: "ann",
  published_at: "2026-12-16T10:00:00Z", revision: 1, draft_by: "ann", draft_at: "2026-12-16T10:00:00Z", problems: [],
  versions: [{ number: 1, note: "first", published_by: "ann", published_at: "2026-12-16T10:00:00Z" }],
  draft: {
    blocks: { start: { type: "start" }, lists: { type: "check", check: "base.lists" }, end: { type: "end" } },
    links: [{ from: "start", way: "next", to: "lists" }, { from: "lists", way: "done", to: "end" }],
  },
};
const shell = (
  <Routes>
    <Route path="/workflows" element={<WorkflowsPage />} />
    <Route path="/workflows/:id" element={<WorkflowEditorPage />} />
  </Routes>
);
const open = (path: string) => renderWithProviders(shell, { initialPath: path, routePath: "*" });

const NAMED = ["button", "textbox", "combobox", "switch", "spinbutton"] as const;
/** Every control a person can reach has a name, and the headings never skip a level. */
function expectStructure({ modal = false } = {}) {
  for (const role of NAMED) {
    expect(screen.queryAllByRole(role, { name: /.+/ }), `a ${role} has no name`).toHaveLength(screen.queryAllByRole(role).length);
  }
  if (modal) return; // behind a dialog the page, with its h1, is hidden from assistive technology
  const levels = screen.getAllByRole("heading").map((h) => Number(h.tagName[1]));
  expect(levels.filter((l) => l === 1)).toHaveLength(1);
  levels.slice(1).forEach((l, i) => expect(l - levels[i]).toBeLessThanOrEqual(1));
}

/** Press Tab until the focused element has this name: fails if it cannot be reached. */
async function tabTo(name: string | RegExp) {
  for (let n = 0; n < 80; n++) {
    await userEvent.tab();
    const active = document.activeElement as HTMLElement | null;
    if (active && NAMED.some((role) => within(document.body).queryAllByRole(role, { name }).includes(active))) return;
  }
  throw new Error(`Tab never reached ${String(name)}`);
}

describe("Workflow pages: structure and keyboard", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(getMe).mockResolvedValue(mockMe as never);
    vi.mocked(api.getBlocks).mockResolvedValue(catalog as never);
    vi.mocked(api.getWorkflow).mockResolvedValue(structuredClone(workflow) as never);
    vi.mocked(api.listWorkflows).mockResolvedValue({
      mode: "compare",
      workflows: [{ ...workflow, running: true }],
    } as never);
    vi.mocked(api.saveDraft).mockResolvedValue({ revision: 2, problems: [] });
  });

  it("names every control on the list and the new workflow dialog", async () => {
    open("/workflows");
    await userEvent.click(await screen.findByRole("button", { name: "New workflow" }));
    await screen.findByRole("dialog");
    expectStructure({ modal: true });
  });

  it("names every control on the editor, with a decision selected", async () => {
    open("/workflows/5");
    await userEvent.click((await screen.findAllByRole("button", { name: /^Lists/ }))[0]);
    await userEvent.click(screen.getByRole("button", { name: "Add a decision after done" }));
    await userEvent.click(screen.getByRole("button", { name: "Add condition" }));
    await userEvent.click(screen.getByRole("button", { name: "History" }));
    await userEvent.click(screen.getByRole("button", { name: "Try on a past case" }));
    expectStructure();
  });

  it("names every control in the publish dialog", async () => {
    open("/workflows/5");
    await userEvent.click(await screen.findByRole("button", { name: "Publish…" }));
    await screen.findByRole("dialog");
    expectStructure({ modal: true });
  });

  it("builds a decision with a condition and saves it from the keyboard alone", async () => {
    open("/workflows/5");
    await screen.findByRole("list", { name: "Steps" });
    await tabTo(/^Lists/);
    await userEvent.keyboard("{Enter}");
    await tabTo("Add a decision after done");
    await userEvent.keyboard("{Enter}");
    await tabTo("Add condition");
    await userEvent.keyboard("{Enter}");
    await tabTo("When yes, go to"); // a way's target is reachable too
    await tabTo("Save draft");
    await userEvent.keyboard("{Enter}");
    await waitFor(() => expect(api.saveDraft).toHaveBeenCalledTimes(1));
    const sent = vi.mocked(api.saveDraft).mock.calls[0][1].definition;
    const decision = Object.values(sent.blocks).find((b) => b.type === "decision") as { branches: { conditions: unknown[] }[] };
    expect(decision.branches[0].conditions).toEqual([{ block: "lists", output: "deny_listed", op: "is", value: false }]);
  });

  it("names every control with the graph on, and reaches the view switch by keyboard", async () => {
    open("/workflows/5");
    await screen.findByRole("list", { name: "Steps" });
    await tabTo("Steps"); // the buttons of a toggle group are moved between with the arrow keys
    await userEvent.keyboard("{ArrowRight}{Enter}");
    expect(await screen.findByRole("region", { name: "Workflow graph" })).toBeInTheDocument();
    expectStructure();
  });
});
