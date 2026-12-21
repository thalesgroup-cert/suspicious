import { describe, it, expect, vi, beforeEach } from "vitest";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes } from "react-router";
import { page } from "@vitest/browser/context";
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
  getReplay: vi.fn(),
  updateWorkflow: vi.fn(),
  deleteWorkflow: vi.fn(),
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

export const open = () => renderWithProviders(shell, { initialPath: "/workflows/5", routePath: "*" });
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

  it("puts a solid panel behind step names and settings over Lure's moving backdrop", async () => {
    localStorage.setItem("suspicious.theme", "lure");
    try {
      open();
      const list = await screen.findByRole("list", { name: "Steps" });
      const opaque = (el: Element | null): boolean =>
        !!el && el !== document.body &&
        (/^rgb\(/.test(getComputedStyle(el).backgroundColor) || opaque(el.parentElement));
      expect(opaque(list)).toBe(true);
      await userEvent.click(within(list).getByRole("button", { name: /Lists/ }));
      expect(opaque(await screen.findByRole("textbox", { name: "Label" }))).toBe(true);
    } finally {
      localStorage.removeItem("suspicious.theme");
    }
  });

  it("gives the graph the window below the header, and links back to the list", async () => {
    await page.viewport(1400, 900);
    try {
      open();
      await userEvent.click(await screen.findByRole("button", { name: "Graph" }));
      const region = await screen.findByRole("region", { name: "Workflow graph" });
      await waitFor(() => {
        const { top, bottom } = region.getBoundingClientRect();
        expect(bottom).toBeLessThanOrEqual(window.innerHeight);
        expect(bottom).toBeGreaterThanOrEqual(window.innerHeight - 24);
        expect(top).toBeLessThan(window.innerHeight / 2);
      });
      expect(screen.getByRole("link", { name: "All workflows" })).toHaveAttribute("href", "/workflows");
    } finally {
      await page.viewport(414, 896);
    }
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

  it("keeps the label of a way that goes to End above the field", async () => {
    open();
    await userEvent.click((await screen.findAllByRole("button", { name: /^Lists/ }))[0]);
    await userEvent.click(screen.getByRole("button", { name: "Set routes apart" }));
    const field = screen.getByRole("combobox", { name: "When done, go to" });
    expect(field).toHaveValue("");
    expect(field.closest(".MuiFormControl-root")?.querySelector("label")).toHaveAttribute("data-shrink", "true");
  });

  it("changes where a way goes", async () => {
    vi.mocked(api.getWorkflow).mockResolvedValue(detail({
      draft: { ...definition(), blocks: { ...definition().blocks, headers: { type: "check", check: "base.headers" } } },
    }) as never);
    open();
    await userEvent.click((await screen.findAllByRole("button", { name: /^Lists/ }))[0]);
    await userEvent.click(screen.getByRole("button", { name: "Set routes apart" }));
    await userEvent.selectOptions(screen.getByRole("combobox", { name: "When done, go to" }), "headers");
    await userEvent.click(within(screen.getByRole("list", { name: "Steps" })).getByRole("button", { name: /^Headers/ }));
    expect(await stepNames()).toEqual(["Start", "Lists", "Headers", "End"]);
  });

  it("shows each step's routes on their own, not the choice made on another step", async () => {
    vi.mocked(api.getWorkflow).mockResolvedValue(detail({
      draft: { ...definition(), blocks: { ...definition().blocks, headers: { type: "check", check: "base.headers" } } },
    }) as never);
    open();
    await userEvent.click((await screen.findAllByRole("button", { name: /^Lists/ }))[0]);
    await userEvent.click(screen.getByRole("button", { name: "Set routes apart" }));
    await userEvent.click(within(screen.getByRole("list", { name: "Steps" })).getByRole("button", { name: /^Headers/ }));
    expect(await screen.findByText("All routes: End")).toBeInTheDocument();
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

const conflict = (revision = 4) =>
  Object.assign(new Error("conflict"), {
    isAxiosError: true,
    response: { status: 409, data: { detail: "changed", changed_by: "bob", changed_at: "2026-12-17T09:00:00Z", revision } },
  });

/** Opens the editor on "Lists" and turns "Required" on: one unsaved edit. */
async function makeAnEdit() {
  const view = open();
  await userEvent.click((await screen.findAllByRole("button", { name: /^Lists/ }))[0]);
  await userEvent.click(screen.getByRole("switch", { name: "Required" }));
  return view;
}

describe("WorkflowEditorPage saving and publishing", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(getMe).mockResolvedValue(mockMe as never);
    vi.mocked(api.getBlocks).mockResolvedValue(catalog as never);
    vi.mocked(api.getWorkflow).mockResolvedValue(detail() as never);
    vi.mocked(api.listWorkflows).mockResolvedValue({ mode: "compare", workflows: [] } as never);
    vi.mocked(api.saveDraft).mockResolvedValue({ revision: 2, problems: [] });
  });

  it("saves the definition with its revision, then is no longer dirty and uses the new revision", async () => {
    await makeAnEdit();
    expect(screen.getByText("Unsaved changes")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Save draft" }));
    await waitFor(() => expect(screen.queryByText("Unsaved changes")).not.toBeInTheDocument());
    const sent = vi.mocked(api.saveDraft).mock.calls[0];
    expect(sent[0]).toBe(5);
    expect(sent[1].revision).toBe(1);
    expect(sent[1].definition.blocks.lists).toMatchObject({ required: true });
    await userEvent.click(screen.getByRole("switch", { name: "Required" }));
    await userEvent.click(screen.getByRole("button", { name: "Save draft" }));
    await waitFor(() => expect(vi.mocked(api.saveDraft).mock.calls[1][1].revision).toBe(2));
  });

  it("shows who changed the draft on a 409 and keeps the edit; Keep mine saves over their revision", async () => {
    vi.mocked(api.saveDraft).mockRejectedValueOnce(conflict());
    await makeAnEdit();
    await userEvent.click(screen.getByRole("button", { name: "Save draft" }));
    expect(await screen.findByText(/bob changed this draft at/)).toBeInTheDocument();
    expect(screen.getByText("Unsaved changes")).toBeInTheDocument();
    expect(screen.getByRole("switch", { name: "Required" })).toBeChecked();
    await userEvent.click(screen.getByRole("button", { name: "Keep mine" }));
    await userEvent.click(screen.getByRole("button", { name: "Save draft" }));
    await waitFor(() => expect(vi.mocked(api.saveDraft).mock.calls[1][1].revision).toBe(4));
    await waitFor(() => expect(screen.queryByText(/bob changed this draft/)).not.toBeInTheDocument());
  });

  it("Load their version replaces the local definition", async () => {
    vi.mocked(api.saveDraft).mockRejectedValueOnce(conflict());
    const theirs = definition();
    (theirs.blocks.lists as { required?: boolean }).required = false;
    theirs.blocks.headers = { type: "check", check: "base.headers" };
    await makeAnEdit();
    vi.mocked(api.getWorkflow).mockResolvedValue(detail({ draft: theirs, revision: 4 }) as never);
    await userEvent.click(screen.getByRole("button", { name: "Save draft" }));
    await userEvent.click(await screen.findByRole("button", { name: "Load their version" }));
    await waitFor(() => expect(screen.queryByText("Unsaved changes")).not.toBeInTheDocument());
    expect(screen.getByRole("switch", { name: "Required" })).not.toBeChecked();
    expect(screen.queryByText(/bob changed this draft/)).not.toBeInTheDocument();
  });

  it("Check saves and lists each problem, marking both steps", async () => {
    vi.mocked(api.saveDraft).mockResolvedValue({
      revision: 2,
      problems: [{ block: "lists", message: "Lists has no way out" }, { block: "end", message: "End is not reached" }],
    });
    open();
    await userEvent.click(await screen.findByRole("button", { name: "Check" }));
    expect(await screen.findByText("Lists has no way out")).toBeInTheDocument();
    expect(screen.getByText("End is not reached")).toBeInTheDocument();
    const steps = screen.getByRole("list", { name: "Steps" });
    expect(within(steps).getAllByText("1 problem")).toHaveLength(2);
    expect(vi.mocked(api.saveDraft)).toHaveBeenCalledTimes(1);
  });

  it("Check says so when the draft has no problems, and drops the message on the next edit", async () => {
    open();
    await userEvent.click(await screen.findByRole("button", { name: "Check" }));
    expect(await screen.findByText("No problems found. The draft is saved and can be published.")).toBeInTheDocument();
    await userEvent.click((await screen.findAllByRole("button", { name: /^Lists/ }))[0]);
    await userEvent.click(screen.getByRole("switch", { name: "Required" }));
    expect(screen.queryByText(/No problems found/)).not.toBeInTheDocument();
  });

  it("says the listed problems are from the last Check once the draft is edited", async () => {
    vi.mocked(api.getWorkflow).mockResolvedValue(detail({ problems: [{ block: "lists", message: "Lists has no way out" }] }) as never);
    open();
    expect(await screen.findByText("Lists has no way out")).toBeInTheDocument();
    expect(screen.queryByText(/Found at the last Check/)).not.toBeInTheDocument();
    await userEvent.click((await screen.findAllByRole("button", { name: /^Lists/ }))[0]);
    await userEvent.click(screen.getByRole("switch", { name: "Required" }));
    expect(screen.getByText(/Found at the last Check/)).toBeInTheDocument();
  });

  it("explains in the badge what the problem is and that Check saves", async () => {
    vi.mocked(api.getWorkflow).mockResolvedValue(detail({ problems: [{ block: "lists", message: "Lists has no way out" }] }) as never);
    open();
    const steps = await screen.findByRole("list", { name: "Steps" });
    expect(within(steps).getByText("1 problem").closest(".MuiChip-root")).toHaveAttribute("title", "Lists has no way out");
    expect(screen.getByRole("button", { name: "Check" })).toHaveAttribute("title", "Saves the draft, then checks it");
  });

  it("scrolls to the settings of the step a problem points at", async () => {
    vi.mocked(api.getWorkflow).mockResolvedValue(detail({ problems: [{ block: "lists", message: "Lists has no way out" }] }) as never);
    const scroll = vi.spyOn(HTMLElement.prototype, "scrollIntoView").mockImplementation(() => undefined);
    open();
    await userEvent.click(await screen.findByText("Lists has no way out"));
    expect(scroll).toHaveBeenCalled();
    scroll.mockRestore();
  });

  it("Save draft does not claim the draft was checked", async () => {
    await makeAnEdit();
    await userEvent.click(screen.getByRole("button", { name: "Save draft" }));
    await waitFor(() => expect(screen.queryByText("Unsaved changes")).not.toBeInTheDocument());
    expect(screen.queryByText(/No problems found/)).not.toBeInTheDocument();
  });

  it("disables Publish while the draft has problems or unsaved changes", async () => {
    vi.mocked(api.getWorkflow).mockResolvedValue(detail({ problems: [{ block: "lists", message: "bad" }] }) as never);
    open();
    expect(await screen.findByRole("button", { name: "Publish…" })).toBeDisabled();
  });

  it("disables Publish after an edit and enables it once saved clean", async () => {
    await makeAnEdit();
    expect(screen.getByRole("button", { name: "Publish…" })).toBeDisabled();
    await userEvent.click(screen.getByRole("button", { name: "Save draft" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Publish…" })).toBeEnabled());
  });

  it("publishes with a note and shows the new version number", async () => {
    vi.mocked(api.publish).mockResolvedValue({ number: 3 });
    open();
    await userEvent.click(await screen.findByRole("button", { name: "Publish…" }));
    await userEvent.type(screen.getByLabelText("Note"), "first release");
    await userEvent.click(screen.getByRole("button", { name: "Publish" }));
    await waitFor(() => expect(api.publish).toHaveBeenCalledWith(5, { revision: 1, note: "first release" }));
    expect(await screen.findByText("Published as version 3")).toBeInTheDocument();
  });

  it("shows the conflict alert when publishing hits a 409", async () => {
    vi.mocked(api.publish).mockRejectedValueOnce(conflict());
    open();
    await userEvent.click(await screen.findByRole("button", { name: "Publish…" }));
    await userEvent.click(screen.getByRole("button", { name: "Publish" }));
    expect(await screen.findByText(/bob changed this draft at/)).toBeInTheDocument();
  });

  it("asks before it makes this workflow the running one, then calls use", async () => {
    vi.mocked(api.getWorkflow).mockResolvedValue(detail({ number: 2, running: false }) as never);
    vi.mocked(api.chooseWorkflow).mockResolvedValue(undefined);
    open();
    await userEvent.click(await screen.findByRole("button", { name: "Run this workflow" }));
    expect(screen.getByText(/compare mode will run this one/i)).toBeInTheDocument();
    expect(api.chooseWorkflow).not.toHaveBeenCalled();
    await userEvent.click(screen.getByRole("button", { name: "Run this one" }));
    await waitFor(() => expect(api.chooseWorkflow).toHaveBeenCalledWith(5));
  });

  it("does not offer Run this workflow for a workflow that is already running", async () => {
    vi.mocked(api.getWorkflow).mockResolvedValue(detail({ number: 2, running: true }) as never);
    open();
    await screen.findByRole("button", { name: "Publish…" });
    expect(screen.queryByRole("button", { name: "Run this workflow" })).not.toBeInTheDocument();
  });

  it("asks before leaving with unsaved changes, and staying keeps the edit", async () => {
    const view = await makeAnEdit();
    await view.router!.navigate("/workflows");
    expect(await screen.findByText("Discard unsaved changes?")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(await screen.findByRole("switch", { name: "Required" })).toBeChecked();
    await view.router!.navigate("/workflows");
    await userEvent.click(await screen.findByRole("button", { name: "Discard" }));
    expect(await screen.findByText("the list")).toBeInTheDocument();
  });

  it("loads an older version into the draft as an unsaved change", async () => {
    const old = definition();
    (old.blocks.lists as { required?: boolean }).required = true;
    vi.mocked(api.getWorkflow).mockResolvedValue(detail({
      number: 2, running: true,
      versions: [{ number: 2, note: "now", published_by: "ann", published_at: "2026-12-17T10:00:00Z" },
        { number: 1, note: "before", published_by: "bob", published_at: "2026-12-16T10:00:00Z" }],
    }) as never);
    vi.mocked(api.getVersion).mockResolvedValue({ number: 1, note: "before", published_by: "bob", published_at: "2026-12-16T10:00:00Z", definition: old });
    open();
    await userEvent.click(await screen.findByRole("button", { name: "History" }));
    await userEvent.click(await screen.findByRole("button", { name: "Load version 1 into draft" }));
    expect(await screen.findByText("Unsaved changes")).toBeInTheDocument();
  });

  it("offers Try on a past case", async () => {
    open();
    await userEvent.click(await screen.findByRole("button", { name: "Try on a past case" }));
    expect(await screen.findByLabelText("Investigation number")).toBeInTheDocument();
  });

  it("offers a replay of the draft over past cases", async () => {
    open();
    await userEvent.click(await screen.findByRole("button", { name: "Replay on past cases" }));
    expect(await screen.findByLabelText("Number of recent cases")).toBeInTheDocument();
  });

  it("opens the replay section by itself when a replay of this workflow is on its way", async () => {
    sessionStorage.setItem("workflow-replay:5", "j1");
    vi.mocked(api.getReplay).mockResolvedValue({ state: "running", total: 4, done: 1, rows: [] });
    open();
    expect(await screen.findByText("1 of 4 cases")).toBeInTheDocument();
    sessionStorage.clear();
  });

  it("undoes and redoes an edit from the buttons", async () => {
    await makeAnEdit();
    expect(screen.getByRole("button", { name: "Redo" })).toBeDisabled();
    await userEvent.click(screen.getByRole("button", { name: "Undo" }));
    expect(screen.queryByText("Unsaved changes")).not.toBeInTheDocument();
    expect(screen.getByRole("switch", { name: "Required" })).not.toBeChecked();
    expect(screen.getByRole("button", { name: "Undo" })).toBeDisabled();
    await userEvent.click(screen.getByRole("button", { name: "Redo" }));
    expect(screen.getByText("Unsaved changes")).toBeInTheDocument();
    expect(screen.getByRole("switch", { name: "Required" })).toBeChecked();
  });

  it("undoes with Ctrl+Z, but leaves the key to a text field that has the focus", async () => {
    await makeAnEdit();
    await userEvent.click(screen.getByRole("heading", { name: "Mine" }));
    await userEvent.keyboard("{Control>}z{/Control}");
    expect(screen.queryByText("Unsaved changes")).not.toBeInTheDocument();
    await userEvent.keyboard("{Control>}{Shift>}z{/Shift}{/Control}");
    expect(screen.getByText("Unsaved changes")).toBeInTheDocument();
    await userEvent.click(screen.getByLabelText("Label"));
    await userEvent.keyboard("{Control>}z{/Control}");
    expect(screen.getByText("Unsaved changes")).toBeInTheDocument();
  });

  it("says whether the draft is saved, saving, or has unsaved changes", async () => {
    let finish: (v: { revision: number; problems: never[] }) => void = () => undefined;
    vi.mocked(api.saveDraft).mockReturnValueOnce(new Promise((r) => { finish = r; }));
    await makeAnEdit();
    expect(screen.queryByText("All changes saved")).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Save draft" }));
    expect(await screen.findByText("Saving…")).toBeInTheDocument();
    finish({ revision: 2, problems: [] });
    expect(await screen.findByText("All changes saved")).toBeInTheDocument();
    expect(screen.queryByText("Saving…")).not.toBeInTheDocument();
  });

  it("keeps an edit made while a save is in flight unsaved", async () => {
    let finish: (v: { revision: number; problems: never[] }) => void = () => undefined;
    vi.mocked(api.saveDraft).mockReturnValueOnce(new Promise((r) => { finish = r; }));
    await makeAnEdit();
    await userEvent.click(screen.getByRole("button", { name: "Save draft" }));
    await userEvent.type(screen.getByLabelText("Label"), "later");
    finish({ revision: 2, problems: [] });
    await waitFor(() => expect(screen.getByRole("button", { name: "Publish…" })).toBeDisabled());
    expect(screen.getByText("Unsaved changes")).toBeInTheDocument();
  });

  it("after Keep mine on a publish conflict the draft is unsaved: Save on, Publish off", async () => {
    vi.mocked(api.publish).mockRejectedValueOnce(conflict());
    open();
    await userEvent.click(await screen.findByRole("button", { name: "Publish…" }));
    await userEvent.click(screen.getByRole("button", { name: "Publish" }));
    await userEvent.click(await screen.findByRole("button", { name: "Keep mine" }));
    expect(screen.getByRole("button", { name: "Publish…" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Save draft" })).toBeEnabled();
    await userEvent.click(screen.getByRole("button", { name: "Save draft" }));
    await waitFor(() => expect(vi.mocked(api.saveDraft).mock.calls[0][1].revision).toBe(4));
  });

  it("asks before Load into draft replaces unsaved edits", async () => {
    const old = definition();
    vi.mocked(api.getWorkflow).mockResolvedValue(detail({
      number: 2, running: true,
      versions: [{ number: 2, note: "now", published_by: "ann", published_at: "2026-12-17T10:00:00Z" },
        { number: 1, note: "before", published_by: "bob", published_at: "2026-12-16T10:00:00Z" }],
    }) as never);
    vi.mocked(api.getVersion).mockResolvedValue({ number: 1, note: "before", published_by: "bob", published_at: "2026-12-16T10:00:00Z", definition: old });
    open();
    await userEvent.click((await screen.findAllByRole("button", { name: /^Lists/ }))[0]);
    await userEvent.click(screen.getByRole("switch", { name: "Required" }));
    await userEvent.click(screen.getByRole("button", { name: "History" }));
    await userEvent.click(await screen.findByRole("button", { name: "Load version 1 into draft" }));
    expect(await screen.findByText("Discard unsaved changes?")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(await screen.findByRole("switch", { name: "Required" })).toBeChecked();
    await userEvent.click(await screen.findByRole("button", { name: "Load version 1 into draft" }));
    await userEvent.click(await screen.findByRole("button", { name: "Discard" }));
    await waitFor(() => expect(screen.queryByText("Unsaved changes")).not.toBeInTheDocument());
  });
});

describe("WorkflowEditorPage edge cases", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(getMe).mockResolvedValue(mockMe as never);
    vi.mocked(api.getBlocks).mockResolvedValue(catalog as never);
    vi.mocked(api.getWorkflow).mockResolvedValue(detail() as never);
    vi.mocked(api.listWorkflows).mockResolvedValue({ mode: "compare", workflows: [] } as never);
    vi.mocked(api.saveDraft).mockResolvedValue({ revision: 2, problems: [] });
  });

  it("opens a draft that has no start block without crashing", async () => {
    vi.mocked(api.getWorkflow).mockResolvedValue(detail({ draft: { blocks: {}, links: [] } }) as never);
    open();
    expect(await screen.findByRole("heading", { name: "Mine" })).toBeInTheDocument();
    expect(screen.getByText("This workflow has no steps.")).toBeInTheDocument();
  });

  it("says not found for an id that is not a number", async () => {
    renderWithProviders(shell, { initialPath: "/workflows/abc", routePath: "*" });
    expect(await screen.findByText("Workflow not found")).toBeInTheDocument();
    expect(api.getWorkflow).not.toHaveBeenCalled();
  });

  it("puts the problems of a refused publish in the list", async () => {
    vi.mocked(api.publish).mockRejectedValueOnce(Object.assign(new Error("x"), {
      isAxiosError: true,
      response: { status: 400, data: { detail: "The workflow has problems.", problems: [{ block: "lists", message: "Lists is wrong" }] } },
    }));
    open();
    await userEvent.click(await screen.findByRole("button", { name: "Publish…" }));
    await userEvent.click(screen.getByRole("button", { name: "Publish" }));
    expect(await screen.findByText("Lists is wrong")).toBeInTheDocument();
    expect(await screen.findByRole("button", { name: "Publish…" })).toBeDisabled();
  });

  it("does not offer Publish while a save is in flight", async () => {
    vi.mocked(api.saveDraft).mockReturnValueOnce(new Promise(() => undefined));
    open();
    await userEvent.click(await screen.findByRole("button", { name: "Check" }));
    expect(screen.getByRole("button", { name: "Publish…" })).toBeDisabled();
  });

  it("says so when their version cannot be loaded", async () => {
    vi.mocked(api.saveDraft).mockRejectedValueOnce(conflict());
    await makeAnEdit();
    vi.mocked(api.getWorkflow).mockRejectedValue(new Error("down"));
    await userEvent.click(screen.getByRole("button", { name: "Save draft" }));
    await userEvent.click(await screen.findByRole("button", { name: "Load their version" }));
    expect(await screen.findByText("Could not load that version.")).toBeInTheDocument();
    expect(screen.getByText("Unsaved changes")).toBeInTheDocument();
  });

  it("says in the confirmation that the published version is what runs", async () => {
    vi.mocked(api.getWorkflow).mockResolvedValue(detail({ number: 2, running: false }) as never);
    open();
    await userEvent.click(await screen.findByRole("button", { name: "Run this workflow" }));
    expect(screen.getByText(/the published version/i)).toBeInTheDocument();
  });
});

/** A box of the graph, found by its block id (its label also shows in the settings). */
const box = (id: string) =>
  waitFor(() => {
    const el = document.querySelector(`.react-flow__node[data-id="${id}"]`);
    if (!el) throw new Error(`no box ${id}`);
    return el;
  });

describe("WorkflowEditorPage graph view", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(getMe).mockResolvedValue(mockMe as never);
    vi.mocked(api.getBlocks).mockResolvedValue(catalog as never);
    vi.mocked(api.getWorkflow).mockResolvedValue(detail() as never);
    vi.mocked(api.listWorkflows).mockResolvedValue({ mode: "compare", workflows: [] } as never);
    vi.mocked(api.saveDraft).mockResolvedValue({ revision: 2, problems: [] });
  });

  it("shows what a tried run did on each box of the graph, and drops it once the draft is edited", async () => {
    vi.mocked(api.tryWorkflow).mockResolvedValue({
      workflow: "Mine", version: null, finished_at: "2026-12-18T10:00:00Z", duration_ms: 5, today: "Safe", level: "Suspicious",
      score: 40, confidence: 0.8, points: 3, rule: "r", reason: "x", left_out: {}, steps: [], not_reached: [], reports_expired: false,
      path: [
        { block: "start", way: "next", status: "", points: 0, duration_ms: 0 },
        { block: "lists", way: "done", status: "done", points: 3, duration_ms: 5 },
        { block: "end", way: "", status: "", points: 0, duration_ms: 0 },
      ],
    } as never);
    open();
    await userEvent.click(await screen.findByRole("button", { name: "Try on a past case" }));
    await userEvent.type(await screen.findByLabelText("Investigation number"), "42");
    await userEvent.click(screen.getByRole("button", { name: "Try" }));
    await screen.findByText(/Workflow: Suspicious/);
    await userEvent.click(screen.getByRole("button", { name: "Graph" }));
    expect(await screen.findByText("done, 3 points, 5 ms")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Steps" }));
    await userEvent.click((await screen.findAllByRole("button", { name: /^Lists/ }))[0]);
    await userEvent.click(screen.getByRole("switch", { name: "Required" }));
    await userEvent.click(screen.getByRole("button", { name: "Graph" }));
    await screen.findByRole("region", { name: "Workflow graph" });
    expect(screen.queryByText("done, 3 points, 5 ms")).not.toBeInTheDocument();
  });

  it("switches between the steps and the graph", async () => {
    open();
    expect(await screen.findByRole("list", { name: "Steps" })).toBeInTheDocument();
    expect(screen.queryByRole("region", { name: "Workflow graph" })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Graph" }));
    expect(await screen.findByRole("region", { name: "Workflow graph" })).toBeInTheDocument();
    expect(screen.queryByRole("list", { name: "Steps" })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Steps" }));
    expect(await screen.findByRole("list", { name: "Steps" })).toBeInTheDocument();
  });

  it("opens the settings of a box that is clicked, and adds a check from them", async () => {
    open();
    await userEvent.click(await screen.findByRole("button", { name: "Graph" }));
    fireEvent.click(await box("lists"));
    expect(await screen.findByRole("heading", { name: "Lists" })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Add a check after done" }));
    await userEvent.click(await screen.findByRole("menuitem", { name: "Headers" }));
    await waitFor(() => expect(document.querySelector('.react-flow__node[data-id="headers"]')).not.toBeNull());
    expect(screen.getByText("Unsaved changes")).toBeInTheDocument();
  });

  it("removes the selected check from the graph with Delete", async () => {
    open();
    await userEvent.click(await screen.findByRole("button", { name: "Graph" }));
    const lists = (await box("lists")) as HTMLElement;
    fireEvent.click(lists);
    await waitFor(() => expect(getComputedStyle(lists).visibility).toBe("visible")); // boxes are hidden until measured
    lists.focus(); // a click in a browser puts the focus on the box
    await userEvent.keyboard("{Delete}");
    expect(await screen.findByText("Unsaved changes")).toBeInTheDocument();
    await waitFor(() => expect(document.querySelector('.react-flow__node[data-id="lists"]')).toBeNull());
  });

  it("does not change a shipped workflow from the graph", async () => {
    vi.mocked(api.getWorkflow).mockResolvedValue(detail({ shipped: true }) as never);
    open();
    await userEvent.click(await screen.findByRole("button", { name: "Graph" }));
    fireEvent.click(await box("lists"));
    await userEvent.keyboard("{Delete}");
    expect(screen.getByText("A shipped workflow is read only. Copy it to change it.")).toBeInTheDocument();
    expect(screen.queryByText("Unsaved changes")).not.toBeInTheDocument();
  });
});

describe("WorkflowEditorPage export", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(getMe).mockResolvedValue(mockMe as never);
    vi.mocked(api.getBlocks).mockResolvedValue(catalog as never);
    vi.mocked(api.getWorkflow).mockResolvedValue(detail({ shipped: true }) as never);
    vi.mocked(api.listWorkflows).mockResolvedValue({ mode: "compare", workflows: [] } as never);
  });

  it("downloads the workflow as a file, a shipped one too", async () => {
    const names: string[] = [];
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
      names.push(this.download);
    });
    open();
    await userEvent.click(await screen.findByRole("button", { name: "Export" }));
    click.mockRestore();
    expect(names).toContain("mine.workflow.json");
  });
});

describe("WorkflowEditorPage rename and delete", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(getMe).mockResolvedValue(mockMe as never);
    vi.mocked(api.getBlocks).mockResolvedValue(catalog as never);
    vi.mocked(api.getWorkflow).mockResolvedValue(detail() as never);
    vi.mocked(api.listWorkflows).mockResolvedValue({ mode: "compare", workflows: [] } as never);
  });

  it("edits the name and description, and shows the server's reason when refused", async () => {
    const user = userEvent.setup();
    vi.mocked(api.getWorkflow).mockResolvedValue(detail({ description: "old words" }) as never);
    vi.mocked(api.updateWorkflow)
      .mockRejectedValueOnce({ response: { status: 400, data: { detail: "A workflow of that name exists." } } })
      .mockResolvedValueOnce(detail({ name: "Ours" }) as never);
    open();
    expect(await screen.findByText("old words")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Edit details" }));
    const field = screen.getByRole("textbox", { name: "Workflow name" });
    expect(field).toHaveValue("Mine");
    await user.clear(field);
    await user.type(field, "Ours");
    const words = screen.getByRole("textbox", { name: "Description" });
    await user.clear(words);
    await user.type(words, "new words");
    await user.click(screen.getByRole("button", { name: "Save details" }));
    expect(await screen.findByText("A workflow of that name exists.")).toBeInTheDocument();
    await user.type(field, "!"); // the refusal was about the name as it was
    expect(screen.queryByText("A workflow of that name exists.")).not.toBeInTheDocument();
    await user.type(field, "{Backspace}");
    await user.click(screen.getByRole("button", { name: "Save details" }));
    await waitFor(() => expect(screen.queryByRole("textbox", { name: "Workflow name" })).not.toBeInTheDocument());
    expect(api.updateWorkflow).toHaveBeenLastCalledWith(5, { name: "Ours", description: "new words" });
  });

  it("archives a workflow and brings it back", async () => {
    const user = userEvent.setup();
    vi.mocked(api.getWorkflow)
      .mockResolvedValueOnce(detail({ number: 1 }) as never)
      .mockResolvedValue(detail({ number: 1, archived: true }) as never);
    vi.mocked(api.updateWorkflow).mockResolvedValue(detail() as never);
    open();
    await user.click(await screen.findByRole("button", { name: "Archive" }));
    expect(api.updateWorkflow).toHaveBeenCalledWith(5, { archived: true });
    expect(await screen.findByText("Archived")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Run this workflow" })).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Unarchive" }));
    expect(api.updateWorkflow).toHaveBeenLastCalledWith(5, { archived: false });
  });

  it("does not offer to archive the workflow that runs", async () => {
    vi.mocked(api.getWorkflow).mockResolvedValue(detail({ number: 1, running: true }) as never);
    open();
    expect(await screen.findByRole("button", { name: "Archive" })).toBeDisabled();
  });

  it("shows Delete as a dangerous action in a theme that recolours buttons", async () => {
    localStorage.setItem("suspicious.theme", "midnight");
    try {
      open();
      const remove = await screen.findByRole("button", { name: "Delete workflow" });
      expect(getComputedStyle(remove).color).toBe("rgb(245, 101, 101)"); // midnight's error red
    } finally {
      localStorage.removeItem("suspicious.theme");
    }
  });

  it("deletes after a confirmation and returns to the list", async () => {
    const user = userEvent.setup();
    vi.mocked(api.deleteWorkflow).mockResolvedValue();
    open();
    await user.click(await screen.findByRole("button", { name: "Delete workflow" }));
    expect(api.deleteWorkflow).not.toHaveBeenCalled();
    await user.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Delete" }));
    expect(await screen.findByText("the list")).toBeInTheDocument();
    expect(api.deleteWorkflow).toHaveBeenCalledWith(5);
  });

  it("offers none of this on a shipped workflow", async () => {
    vi.mocked(api.getWorkflow).mockResolvedValue(detail({ shipped: true }) as never);
    open();
    await screen.findByRole("button", { name: "Export" });
    expect(screen.queryByRole("button", { name: "Edit details" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Archive" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Delete workflow" })).not.toBeInTheDocument();
  });
});
