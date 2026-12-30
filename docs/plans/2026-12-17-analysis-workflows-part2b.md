# Analysis Workflows, Part 2b (Editor Page) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** CERT and Admin users edit, check, try, publish and choose a mail workflow from a page in the web app.

**Architecture:** A `workflows` feature in `suspicious-ui` over the part 2a API. The editor works on a plain definition object through pure functions (`model.ts`), shown as an ordered list of steps with a settings panel, so everything is reachable by keyboard. TanStack Query holds server state; the open draft is local state saved by revision.

**Tech Stack:** React 19, TypeScript, MUI v9, React Router v8, TanStack Query v5, Vitest + Testing Library. No new dependency.

**Spec:** [2026-12-14-analysis-workflows-design.md](../specs/2026-12-14-analysis-workflows-design.md), "Pages" and "Block contract". Backend: [2026-12-16-analysis-workflows-part2a.md](2026-12-16-analysis-workflows-part2a.md), merged.

**Not in 2b (my calls, each its own later step):**
- The drawn graph (`@xyflow/react`). The list of steps is the spec's required keyboard alternative and covers every edit; a canvas can read and write the same definition later. Part 2c.
- Greying out blocks whose connector is off, and "what this block sends and to whom": the catalog has neither yet; they arrive with the first connector block (part 3).
- A Settings control for the mode: the page shows it, read only.

## Global Constraints

- The page and its nav item need the permission `manage_workflows`; others are redirected to `/`.
- Everything the graph can do is possible with the keyboard: every control is a native or MUI control with a label.
- Mail text is data: the page shows what the API returns (labels, details, notes) as plain text, never markup or links.
- A save names the revision it started from; a refused save (409) keeps the user's version on screen and says who changed the draft and when.
- Nothing is saved, published or chosen without a button press. Leaving with unsaved changes asks first.
- Definition shape: `blocks` (id to `{type: start|check|decision|end, ...}`) and `links` (`{from, way, to}`); a way with no link goes to the end block. Operators `is`, `is_not`, `at_least`, `at_most`, `contains`; `over` is `any`, `all` or `count`; a branch joins its conditions with `all` or `any`. At most 60 blocks.
- No new dependency; existing components and theme only. Page text is English like the rest of the app.

## Review Focus

1. A 409 on save or publish: the user's edits are not lost and the message names who changed the draft (Task 8).
2. Removing a block in the middle of the flow: the flow stays connected, no link points at it (Task 3).
3. Removing a decision branch or a block that a later condition reads: the problem shows up in the list, not as a crash (Tasks 3, 7).
4. A draft the server rejects with several problems: each one is shown next to its step (Task 8).
5. A user without the permission, and a workflow id that does not exist: redirect, and a clear "not found" (Tasks 2, 5).

## Running the tests

`ww test frontend src/features/workflows` from the repository root (`ww test frontend` runs Vitest in the toolchain image). Lint and types:

```bash
docker run --rm -v "$PWD/suspicious-ui:/work" -w /work ways/toolchain:$(cat ~/ways-of-working/env/toolchain/VERSION) \
  bash -c "pnpm install --frozen-lockfile && pnpm lint && pnpm exec tsc -b"
```

Backend: `ww test backend <label>`. Paths under `suspicious-ui/src/` unless said.

---

### Task 1: The draft's problems in the detail answer (backend)

**Files:**
- Modify: `Suspicious/Suspicious/api/views/workflows.py` (`_detail`)
- Test: `Suspicious/Suspicious/api/tests/test_workflows_api.py`

**Interfaces:**
- Produces: `GET workflows/<id>/` gains `problems: [{block, message}]`, those of `draft` (`editing.problems`), `[]` when there is none.

- [ ] **Step 1: Write the failing test** in `WorkflowApiTests`:

```python
    def test_detail_lists_the_problems_of_a_saved_draft(self):
        made = self.client.post(self.url("workflows"), {"name": "Mine", "copy_of": self.starter.pk}, format="json")
        pk = made.data["id"]
        self.assertEqual(made.data["problems"], [])
        self.client.put(self.url("workflow-draft", pk), {"definition": {"blocks": {}, "links": []},
                                                          "revision": made.data["revision"]}, format="json")
        self.assertTrue(self.client.get(self.url("workflow-detail", pk)).data["problems"])
```

- [ ] **Step 2: Run** `ww test backend api.tests.test_workflows_api`, expect a `KeyError: 'problems'`.
- [ ] **Step 3: Add** `"problems": editing.problems(draft) if draft is not None else []` to `_detail`.
- [ ] **Step 4: Run** the module, expect OK.
- [ ] **Step 5: Commit** `feat(api): list a draft's problems in the workflow detail`

### Task 2: The page shell, route and nav

**Files:**
- Modify: `api/permissions.ts`, `test/permissions.ts`, `layouts/nav.ts`, `layouts/navConfig.tsx`, `layouts/AppLayout.tsx`, `app/router.tsx`
- Create: `pages/WorkflowsPage.tsx` (a heading and a placeholder for now)
- Test: `layouts/__tests__/nav.test.ts`, `pages/__tests__/WorkflowsPage.test.tsx`

**Interfaces:**
- Produces: `Permission` includes `"manage_workflows"`; `NavItemConfig.requiresPermission?: Permission`;
  `filterItems(items, isElevated: boolean, has?: (p: Permission) => boolean)`: an item with `requiresPermission` shows only when `has` says yes.
  Nav item "Workflows" (`/workflows`) in `WORKSPACE_NAV`; routes `/workflows` and `/workflows/:id`, both `requirePerm="manage_workflows"`.
  In `test/permissions.ts`, `Admin` and `CERT` hold `manage_workflows`.

- [ ] **Step 1: Write the failing tests.**

```ts
// nav.test.ts, inside describe("filterItems")
  it("shows an item that needs a permission only to someone who holds it", () => {
    const gated = { ...item("/workflows", "Workflows"), requiresPermission: "manage_workflows" as const };
    expect(filterItems([gated], true, () => false)).toHaveLength(0);
    expect(filterItems([gated], false, (p) => p === "manage_workflows")).toHaveLength(1);
    expect(filterItems([gated], true)).toHaveLength(0); // no answer given: hidden
  });
```

`WorkflowsPage.test.tsx`: a router with `ProtectedRoute requirePerm="manage_workflows"` around the page, `getMe` mocked as in `pages/__tests__/InvestigationPage.test.tsx`; a CISO ends on `/`, a CERT user sees the heading "Workflows".

- [ ] **Step 2: Run** `ww test frontend src/layouts src/pages/__tests__/WorkflowsPage.test.tsx`, expect failures.
- [ ] **Step 3: Implement.** `AppLayout` passes `(p) => can(me, p)`.
- [ ] **Step 4: Run** the same, expect OK; run `ww test frontend src/layouts` for regressions.
- [ ] **Step 5: Commit** `feat(ui): workflows route and nav item`

### Task 3: The definition model

**Files:**
- Create: `features/workflows/model.ts`
- Test: `features/workflows/__tests__/model.test.ts`

**Interfaces:**
- Produces (all pure, never mutate their input, return a new `Definition`):
  - types `Block`, `Branch`, `Condition`, `Link`, `Definition`, `Outputs = Record<string, Record<string, "bool" | "int" | "str">>`
  - `order(def): string[]`: block ids in flow order, start first, a block after its predecessors; unreachable blocks last
  - `waysOf(block): string[]`: `start` → `["next"]`, `check` → `["done","no_data","failed"]`, `decision` → branch ways then `"otherwise"`, `end` → `[]`
  - `targetOf(def, id, way): string | null`
  - `setLink(def, id, way, to: string | null): Definition`; `null` removes the link
  - `addCheck(def, check: string, label: string, from: { id: string; way: string }): { def: Definition; id: string }`: the new block takes over the link from `from`; its `done` goes to the old target; the id is unique and made of the check key
  - `addDecision(def, from): { def; id }` with one branch `yes`
  - `removeBlock(def, id): Definition`: not start or end; links into it go to where its first way led
  - `updateBlock(def, id, patch): Definition`
  - `addBranch`, `updateBranch(def, id, index, patch)`, `removeBranch(def, id, index)` (drops that way's link)
  - `earlierOutputs(def, id, outputs): { block: string; label: string; output: string; type: string }[]`: outputs of the checks before `id`

- [ ] **Step 1: Write the failing test**

```ts
import { describe, expect, it } from "vitest";
import { addBranch, addCheck, addDecision, earlierOutputs, order, removeBlock, removeBranch, setLink, waysOf,
  type Definition } from "../model";

const base = (): Definition => ({
  blocks: { start: { type: "start" }, a: { type: "check", check: "base.lists" }, end: { type: "end" } },
  links: [{ from: "start", way: "next", to: "a" }, { from: "a", way: "done", to: "end" }],
});
const outputs = { "base.lists": { deny_listed: "bool" }, "base.headers": { spf_fail: "bool" } };

describe("model", () => {
  it("orders the blocks of the flow", () => expect(order(base())).toEqual(["start", "a", "end"]));

  it("inserts a check after a way and keeps the flow connected", () => {
    const { def, id } = addCheck(base(), "base.headers", "Headers", { id: "a", way: "done" });
    expect(order(def)).toEqual(["start", "a", id, "end"]);
    expect(def.links).toContainEqual({ from: "a", way: "done", to: id });
    expect(def.links).toContainEqual({ from: id, way: "done", to: "end" });
  });

  it("gives every new block its own id", () => {
    const one = addCheck(base(), "base.headers", "Headers", { id: "a", way: "done" });
    const two = addCheck(one.def, "base.headers", "Headers", { id: "a", way: "done" });
    expect(two.id).not.toBe(one.id);
  });

  it("removes a block in the middle and reconnects its neighbours", () => {
    const { def, id } = addCheck(base(), "base.headers", "Headers", { id: "a", way: "done" });
    const after = removeBlock(def, id);
    expect(after.blocks[id]).toBeUndefined();
    expect(after.links.some((l) => l.from === id || l.to === id)).toBe(false);
    expect(order(after)).toEqual(["start", "a", "end"]);
  });

  it("does not remove the start or the end", () => {
    expect(removeBlock(base(), "start")).toEqual(base());
    expect(removeBlock(base(), "end")).toEqual(base());
  });

  it("never changes its input", () => {
    const input = base();
    const copy = structuredClone(input);
    removeBlock(addCheck(input, "base.headers", "H", { id: "a", way: "done" }).def, "a");
    expect(input).toEqual(copy);
  });

  it("names the ways of a decision after its branches", () => {
    const { def, id } = addDecision(base(), { id: "a", way: "done" });
    expect(waysOf(def.blocks[id])).toEqual(["yes", "otherwise"]);
    const more = addBranch(def, id);
    expect(waysOf(more.blocks[id])).toHaveLength(3);
  });

  it("drops the link of a removed branch", () => {
    const { def, id } = addDecision(base(), { id: "a", way: "done" });
    const linked = setLink(def, id, "yes", "end");
    expect(removeBranch(linked, id, 0).links.some((l) => l.from === id && l.way === "yes")).toBe(false);
  });

  it("offers only the outputs of earlier checks", () => {
    const one = addCheck(base(), "base.headers", "Headers", { id: "a", way: "done" });
    const { def, id } = addDecision(one.def, { id: one.id, way: "done" });
    expect(earlierOutputs(def, id, outputs).map((o) => `${o.block}.${o.output}`)).toEqual(["a.deny_listed", `${one.id}.spf_fail`]);
    expect(earlierOutputs(def, "a", outputs)).toEqual([]);
  });
});
```

- [ ] **Step 2: Run** `ww test frontend src/features/workflows/__tests__/model.test.ts`, expect an import failure.
- [ ] **Step 3: Implement `model.ts`** with the signatures above. A decision's new branch way is `yes`, then `branch 2`, and so on, never `otherwise` and never a repeat.
- [ ] **Step 4: Run, expect** OK.
- [ ] **Step 5: Commit** `feat(ui): the workflow definition model`

### Task 4: API calls and hooks

**Files:**
- Create: `features/workflows/api.ts`, `features/workflows/queryKeys.ts`, `features/workflows/hooks.ts`
- Modify: `api/endpoints.ts` (`workflows: "/workflows/"`)
- Test: `features/workflows/__tests__/hooks.test.tsx` (pattern of `features/aiModel/__tests__/hooks.test.tsx`)

**Interfaces:**
- Produces in `api.ts` (types follow the 2a answers): `listWorkflows()`, `getBlocks()`, `getWorkflow(id)`, `createWorkflow({name, copy_of})`, `saveDraft(id, {definition, revision})`, `publish(id, {revision, note})`, `getVersion(id, number)`, `useWorkflow(id)`, `tryWorkflow(id, caseId)` (returns the `WorkflowRun` type of `features/investigation/api.ts` plus `reports_expired`).
  `export class Conflict extends Error { changedBy: string | null; changedAt: string | null; revision: number }` and `export function asConflict(error: unknown): Conflict | null` (an Axios 409).
- Produces in `hooks.ts`: `useWorkflows()`, `useBlocks()`, `useWorkflow(id)`, and mutations `useCreate()`, `useSave()`, `usePublish()`, `useChoose()`, `useTry()`. Mutations invalidate `["workflows"]`. `useSave` and `usePublish` do not toast a 409: the page shows it.
  Query keys: `["workflows"]`, `["workflows", id]`, `["workflows", "blocks"]`.

- [ ] **Step 1: Write the failing test.** `asConflict` of a 409 with `{detail, changed_by, changed_at, revision}` returns a `Conflict` with those fields; of a 400 or a non-error, `null`. `useWorkflows` calls `listWorkflows` under `["workflows"]`. After `useSave().mutateAsync` succeeds, `["workflows"]` is invalidated; after a 409 it is not, and the mutation error is the original error.
- [ ] **Step 2: Run** the module, expect an import failure.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run, expect** OK.
- [ ] **Step 5: Commit** `feat(ui): workflow API calls and hooks`

### Task 5: The list page

**Files:**
- Modify: `pages/WorkflowsPage.tsx`
- Create: `features/workflows/components/WorkflowList.tsx`, `features/workflows/components/NewWorkflowDialog.tsx`
- Test: `pages/__tests__/WorkflowsPage.test.tsx`

**Interfaces:**
- Consumes: `useWorkflows`, `useCreate`
- Produces: a table of workflows (name, current version, who published and when, a "Running" chip), the mode ("Compare mode is on" or "off, nothing runs") as read-only text, a link to each workflow's editor (`/workflows/:id`) and a "New workflow" dialog (name, which workflow to copy) that opens the editor after creating.

- [ ] **Step 1: Write the failing tests** (hooks mocked): the starter and a custom workflow are listed, the running one is marked, mode text matches `mode`; "New workflow" posts `{name, copy_of}` and navigates to `/workflows/<id>`; a name the server refuses (400 `{detail}`) shows the detail in the dialog and keeps it open; an empty list of workflows shows the loading state then an error alert when the request fails.
- [ ] **Step 2: Run, expect** failures.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run, expect** OK.
- [ ] **Step 5: Commit** `feat(ui): workflow list page`

### Task 6: The editor: steps and check blocks

**Files:**
- Create: `pages/WorkflowEditorPage.tsx`, `features/workflows/components/StepList.tsx`, `features/workflows/components/CheckSettings.tsx`, `features/workflows/useDraft.ts`
- Modify: `app/router.tsx` (the `:id` route uses this page)
- Test: `pages/__tests__/WorkflowEditorPage.test.tsx`

**Interfaces:**
- Consumes: `model.ts`, `useWorkflow`, `useBlocks`
- Produces: `useDraft(server)`: `{ definition, revision, dirty, edit(fn: (d: Definition) => Definition), reset(definition, revision) }` over the server's draft, with `dirty` true when the local definition differs from the last saved one.
  The page: a title, the steps in `order()` as a list (each a button: label, its check name, "required" chip, problem count), a "Add a check" menu per step way (checks from `useBlocks`, grouped by layer), and a settings panel for the selected step. `CheckSettings`: label, the check (a select), "Required" switch, and for each way a select "then go to" over the other steps or "End". "Remove step" for blocks other than start and end. A shipped workflow opens read-only with a "Copy to edit" button and no edit controls. An id that does not exist shows "Workflow not found" and a link back.

- [ ] **Step 1: Write the failing tests** (the API mocked with a small starter-like definition):
  - opening `/workflows/5` lists the steps in flow order by label;
  - choosing "Add a check" under a step's `done` and picking "Headers" adds a step after it and selects it;
  - "Remove step" removes it and the steps around it stay linked (the "then go to" of the one before names the one after);
  - a shipped workflow shows no "Add a check" or "Remove step" and offers "Copy to edit";
  - a 404 for the workflow shows "Workflow not found".
- [ ] **Step 2: Run, expect** failures.
- [ ] **Step 3: Implement.** Keyboard: the step list is one tab stop with arrow keys, as MUI `List` buttons; every select has a label.
- [ ] **Step 4: Run, expect** OK.
- [ ] **Step 5: Commit** `feat(ui): workflow editor steps`

### Task 7: The editor: decisions

**Files:**
- Create: `features/workflows/components/DecisionSettings.tsx`
- Modify: `StepList.tsx`, `pages/WorkflowEditorPage.tsx`
- Test: `features/workflows/__tests__/DecisionSettings.test.tsx`

**Interfaces:**
- Consumes: `model.ts` (`earlierOutputs`, branch functions), `useBlocks().operators/overs/joins`
- Produces: `DecisionSettings({definition, id, outputs, onChange})`: label; for each branch its name, "all" or "any" of its conditions, and each condition as three fields (an earlier output, an operator, a value; a value is a switch for a bool output, a number for an int, text for a str; `over` appears for steps that give several results); "Add condition", "Add branch", "Remove branch"; each way's "then go to". An output of a block that no longer exists stays shown as `<block>.<output> (missing)` so the user can fix it.

- [ ] **Step 1: Write the failing tests:** adding a branch and a condition on `a.deny_listed` with `is` and a switch on produces `{block: "a", output: "deny_listed", op: "is", value: true}`; an int output offers `at_least` and takes a number; `contains` is offered for text outputs only; a condition on a removed block shows "(missing)" and does not throw; the output choices are exactly `earlierOutputs`.
- [ ] **Step 2: Run, expect** failures.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run, expect** OK.
- [ ] **Step 5: Commit** `feat(ui): workflow decision editor`

### Task 8: Save, check, publish, choose

**Files:**
- Create: `features/workflows/components/ProblemsAlert.tsx`, `features/workflows/components/ConflictAlert.tsx`, `features/workflows/components/PublishDialog.tsx`
- Modify: `pages/WorkflowEditorPage.tsx`, `features/workflows/useDraft.ts`
- Test: `pages/__tests__/WorkflowEditorPage.test.tsx`

**Interfaces:**
- Produces: buttons "Save draft", "Check", "Publish…", "Run this workflow". "Check" saves, then shows the server's `problems` in a list, each pointing at its step, and the step list marks the steps with problems. "Publish…" asks for a note (up to 200 characters) and is disabled while the draft is unsaved or has problems. "Run this workflow" is shown for a published workflow that is not running, with a confirmation that says compare mode will run this one. A 409 shows `ConflictAlert` ("<name> changed this draft at <time>") with two buttons: "Load their version" (replaces the local definition) and "Keep mine" (keeps it, adopts the server's revision, so the next save overwrites on purpose). Leaving the page, or reloading, with unsaved changes asks first (`useBlocker` and `beforeunload`).

- [ ] **Step 1: Write the failing tests:**
  - Save sends `{definition, revision}`, then `dirty` is false and the revision is the answer's;
  - a 409 on save shows who changed it, leaves the edited definition on screen, "Keep mine" makes the next save use the server's revision, "Load their version" shows theirs;
  - Check with two problems lists both and marks both steps;
  - Publish is disabled with problems or unsaved changes, sends the note, and shows the new version number;
  - a 409 on publish shows the same alert;
  - "Run this workflow" asks to confirm, then calls `use`;
  - navigating away with unsaved changes shows the confirmation and staying keeps the edit.
- [ ] **Step 2: Run, expect** failures.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run, expect** OK.
- [ ] **Step 5: Commit** `feat(ui): save, check, publish and choose a workflow`

### Task 9: History and comparing two versions

**Files:**
- Create: `features/workflows/diff.ts`, `features/workflows/components/HistoryPanel.tsx`
- Modify: `pages/WorkflowEditorPage.tsx`
- Test: `features/workflows/__tests__/diff.test.ts`, `features/workflows/__tests__/HistoryPanel.test.tsx`

**Interfaces:**
- Produces: `diff(before: Definition, after: Definition): { added: string[]; removed: string[]; changed: { id: string; what: string[] }[]; linksAdded: string[]; linksRemoved: string[] }`, with block ids shown by label when it has one, `what` naming the fields that differ (`check`, `required`, `label`, `branches`). `HistoryPanel`: the versions (number, note, who, when), two selects "Compare" and "with" (default: the current and the previous), the diff as lists, and "Load into draft" for a version, which replaces the local definition (unsaved, so the user saves and publishes it: that is going back).

- [ ] **Step 1: Write the failing tests:** `diff` of equal definitions is empty; a changed `required` is `changed` with `["required"]`; an added check is in `added`; a rerouted link is in both link lists; the panel fetches the two versions, renders the lists, and "Load into draft" marks the draft dirty with that definition.
- [ ] **Step 2: Run, expect** failures.
- [ ] **Step 3: Implement.** Link entries are `"<from> on <way> goes to <to>"`.
- [ ] **Step 4: Run, expect** OK.
- [ ] **Step 5: Commit** `feat(ui): workflow history and comparison`

### Task 10: Try on a past case

**Files:**
- Modify: `features/investigation/components/WorkflowRunSection.tsx` (extract `WorkflowRunView({ run })`, the part that draws a run), `features/workflows/api.ts`
- Create: `features/workflows/components/TryPanel.tsx`
- Modify: `pages/WorkflowEditorPage.tsx`
- Test: `features/workflows/__tests__/TryPanel.test.tsx`, the existing `features/investigation` tests for `WorkflowRunSection`

**Interfaces:**
- Produces: `WorkflowRunView({ run: WorkflowRun })`, used by the case page and by `TryPanel`. `TryPanel({ workflowId, dirty })`: a case number field and "Try", the result through `WorkflowRunView`, a line "Reports older than 30 days are deleted: those checks ran without them" when `reports_expired`, and a note "Tried on the saved draft" (with a warning when `dirty`). 404 shows "Investigation not found."; 400 lists the workflow's problems; 429 shows the server's message.

- [ ] **Step 1: Write the failing tests:** the case page still renders the same text (existing tests stay green); Try sends the case number and shows the level and steps; `reports_expired` shows the line; a 404, a 400 with problems and a 429 each show their message; with `dirty` the warning shows.
- [ ] **Step 2: Run** `ww test frontend src/features/investigation src/features/workflows`, expect failures.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run, expect** OK.
- [ ] **Step 5: Commit** `feat(ui): try a workflow on a past case`

### Task 11: Keyboard, accessibility, docs, whole suite

**Files:**
- Test: `pages/__tests__/WorkflowEditorPage.a11y.test.tsx` (pattern of `CampaignsPage.a11y.test.tsx`)
- Modify: `../../docs/components/backend/workflows.md` (a section "The editor page")

- [ ] **Step 1: Write the test:** build a workflow from scratch with `userEvent.keyboard` only (add a check, add a decision with a condition, link a way, save); and the axe check of the page used by `CampaignsPage.a11y.test.tsx` finds no violation on the list, the editor and the publish dialog.
- [ ] **Step 2: Run, expect** failures where a control has no name or cannot be reached; fix them in the components.
- [ ] **Step 3: Document** the page, what it cannot do yet (graph, connector greying), and who may use it.
- [ ] **Step 4: Run** `ww test frontend` (whole), then the lint and type command above, expecting no error. Run `ww test backend api.tests.test_workflows_api`.
- [ ] **Step 5: Commit** `feat(ui): workflow editor keyboard use and docs`
