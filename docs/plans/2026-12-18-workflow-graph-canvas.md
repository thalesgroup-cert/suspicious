# Workflow graph canvas (part 2c) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Show the workflow draft as an automatically laid-out graph in the editor, and let the user connect, add, remove and select blocks on it.

**Architecture:** Pure functions in `features/workflows/` (`layout.ts`, `flow.ts`) turn a `Definition` into positions, nodes and edges and turn a connection into a new definition with the existing `model.ts` functions. A `FlowCanvas` component draws them with `@xyflow/react` and calls the editor's own `edit` and `select`. No backend change, no stored positions.

**Tech Stack:** React 19, MUI v9, `@xyflow/react` 13.1.0 (new, pinned), Vitest in real Chromium, `ww test frontend`.

**Spec:** [2026-12-17-workflow-graph-canvas-design.md](../specs/2026-12-17-workflow-graph-canvas-design.md). Editor it extends: [2026-12-17-analysis-workflows-part2b.md](2026-12-17-analysis-workflows-part2b.md), merged.

## Global Constraints

- New dependency `@xyflow/react` pinned exactly to `13.1.0` (MIT). No other dependency. Install with the toolchain image as the host user (`docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$PWD/suspicious-ui:/work" -w /work ways/toolchain:$(cat ~/ways-of-working/env/toolchain/VERSION) pnpm add -E @xyflow/react@13.1.0`); the repo's release-age policy must accept it, otherwise stop and report.
- Boxes are not draggable; nothing about layout is saved; the definition keeps its shape (`blocks`, `links`).
- Labels, notes and ids are drawn as plain text only.
- Every edit goes through the functions of `model.ts` (`setLink`, `addCheck`, `addDecision`, `removeBlock`); the canvas holds no copy of the definition.
- A shipped workflow is read only on the canvas: no connecting, no deleting.
- Commit subjects at most 72 characters, Conventional Commits, no trailers. `git add <paths>`, never `-A`.
- Paths are under `suspicious-ui/src/` unless said.

## Review Focus

1. A connection that would make a loop, go to Start, leave End or go to itself is refused with a reason and changes nothing (Task 2).
2. A flow with a loop or an unreachable block still lays out and renders, no hang, no overlap of two boxes (Task 1).
3. A way with no link is drawn as a dashed arrow to End, and that arrow cannot be deleted (Tasks 2, 3).
4. Deleting a block on the canvas reconnects its neighbours exactly as the list does, and Start and End cannot be deleted (Task 3).
5. A workflow of 60 blocks, and a draft with no start block, render without error (Tasks 1, 3).

## File map

- Create `features/workflows/layout.ts`, `flow.ts`; `components/BlockNode.tsx`, `components/FlowCanvas.tsx`
- Modify `components/WorkflowEditor.tsx` (the Steps | Graph switch), `package.json`, `pnpm-lock.yaml`
- Tests `features/workflows/__tests__/layout.test.ts`, `flow.test.ts`, `FlowCanvas.test.tsx`; extend `pages/__tests__/WorkflowEditorPage.test.tsx` and `.a11y.test.tsx`
- Docs: `docs/components/backend/workflows.md`, section "The editor page"

### Task 1: Dependency and layout

**Files:** Modify `package.json`, `pnpm-lock.yaml`; Create `features/workflows/layout.ts`; Test `features/workflows/__tests__/layout.test.ts`

**Interfaces:**
- Produces: `layout(def: Definition): Record<string, { x: number; y: number }>` and the constants `COLUMN_WIDTH = 280`, `ROW_HEIGHT = 120`.

- [ ] **Step 1: Install the dependency** with the command in Global Constraints. Expected: `package.json` shows `"@xyflow/react": "13.1.0"`; `git status` shows only `package.json` and `pnpm-lock.yaml` changed.
- [ ] **Step 2: Write the failing tests** in `layout.test.ts`: (a) the start is in column 0 and a block's column is one more than the largest column among its predecessors (a diamond start→a→c, start→b→c puts c in column 2, a and b in column 1 with different rows, ordered as `order(def)` orders them); (b) the end block is alone in the last column; (c) a definition with a loop (`a→b→a`) returns a position for every block and finishes; (d) an unreachable block gets a position different from every other block; (e) `{blocks:{}, links:[]}` returns `{}`; (f) a 60-block chain gives 60 distinct positions.
- [ ] **Step 3: Run** `ww test frontend src/features/workflows/__tests__/layout.test.ts`. Expected: FAIL (module missing).
- [ ] **Step 4: Implement `layout`.** Column = longest path from the start over `def.links`, found with a memoised walk that stops on a block already on the walk (a loop); if a loop was met, use one column per block in `order(def)` instead. Rows = position inside the column, in `order(def)` order. End block: column = last used column + 1. Unreachable blocks: after the others, in the column of the end block's left neighbour, below existing rows. x = column × `COLUMN_WIDTH`, y = row × `ROW_HEIGHT`.
- [ ] **Step 5: Run the test, expect PASS.** Commit `feat(ui): lay out the workflow graph`.

### Task 2: Nodes, edges and connecting

**Files:** Create `features/workflows/flow.ts`; Test `features/workflows/__tests__/flow.test.ts`

**Interfaces:**
- Consumes: `layout`, `model.ts` (`waysOf`, `targetOf`, `setLink`, `startId`), `stepLabel`, `Problem`, `CheckInfo`.
- Produces: `type BlockData = { label: string; kind: "start" | "check" | "decision" | "end"; ways: string[]; problems: number; required: boolean }`; `toFlow(def, problems, checks): { nodes: Node<BlockData>[]; edges: Edge[] }` (node type `"block"`, `draggable: false`, `deletable` only for check and decision; one edge per link with `sourceHandle` = the way and `id` `"<from>:<way>"`; for a way with no link and an end block, an edge to End with `id` `"<from>:<way>:end"`, `data: { implicit: true }`, dashed style, `deletable: false`); `connect(def, c: { source: string; sourceHandle: string | null; target: string }): { def: Definition } | { refused: string }`.

- [ ] **Step 1: Write the failing tests.** `toFlow`: node count equals block count, labels from `stepLabel`, `problems` counts per block, `ways` equal `waysOf`; every way yields exactly one edge, implicit ones marked and not deletable, none when there is no end block; start and end nodes are not deletable. `connect`: a valid connection equals `setLink(def, source, way, target)`; refusals with these exact texts and the definition untouched: from End `"End has no way out."`, to Start `"Nothing leads back to Start."`, to itself `"A step cannot lead to itself."`, a loop `"That would make a loop."`; replacing an existing link of the same way is allowed and is not a loop through its own old target; a missing `sourceHandle` is refused with `"Pick a way to connect from."`.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement `toFlow` and `connect`** with the signatures above. The loop test: after removing the link being replaced, the target must not reach the source over the remaining links.
- [ ] **Step 4: Run, expect PASS.** Commit `feat(ui): turn a workflow into graph nodes and edges`.

### Task 3: The canvas

**Files:** Create `components/BlockNode.tsx`, `components/FlowCanvas.tsx`; Test `features/workflows/__tests__/FlowCanvas.test.tsx`

**Interfaces:**
- Consumes: `toFlow`, `connect`, `removeBlock`, `startId`.
- Produces: `FlowCanvas({ definition, checks, problems, selected, readOnly, edit, onSelect, onRefused })`: `edit: (change: (d: Definition) => Definition) => void`, `onSelect: (id: string) => void`, `onRefused: (reason: string) => void`. `BlockNode` draws the label as text, a chip with the problem count, "Required" for a required check, and one source handle per way labelled with its name, one target handle (none on Start).

- [ ] **Step 1: Write the failing tests** (wrap the canvas in a 600 × 400 box; the tests run in a real browser): boxes show their labels; clicking a box calls `onSelect` with its id and the selected box has `aria-selected="true"` (or the library's `selected` class); with `readOnly` the connecting and deleting props are off (assert that selecting still works and that pressing Delete on a selected check calls `edit` zero times); pressing Delete with a check selected calls `edit` once and applying the change to the definition equals `removeBlock`; Delete on Start or End does nothing; a definition with no start block renders without error; the region has the accessible name "Workflow graph".
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.** `ReactFlow` with `nodeTypes={{ block: BlockNode }}`, `nodesDraggable={false}`, `nodesConnectable={!readOnly}`, `deleteKeyCode={readOnly ? null : "Delete"}`, `fitView`, `ariaLabelConfig` (or `aria-label`) "Workflow graph", `onNodeClick` and `onSelectionChange` to `onSelect`, `onNodesDelete` calling `edit(removeBlock)` for each, `onEdgesDelete` calling `edit(setLink(..., null))` for real links only, `onConnect` calling `connect` and either `edit` or `onRefused`, `isValidConnection` using the same `connect` result. Import the library's stylesheet once. Nodes and edges come from `toFlow` on every render (memoised on definition and problems); the canvas holds no copy.
- [ ] **Step 4: Run, expect PASS.** Commit `feat(ui): a graph canvas for the workflow editor`.

### Task 4: Add a block by dropping a connection

**Files:** Modify `components/FlowCanvas.tsx`; Test `features/workflows/__tests__/FlowCanvas.test.tsx`

**Interfaces:**
- Produces: when a connection from a way is dropped on empty canvas (`onConnectEnd` without a target), a menu opens at the pointer with the checks grouped by layer and an item "Decision"; choosing one calls `edit` with `addCheck(d, key, label, { id, way })` or `addDecision(d, { id, way })` and then `onSelect(newId)`. Disabled items when the workflow is at `maxBlocks` (new prop `maxBlocks: number`).

- [ ] **Step 1: Write the failing tests** by rendering the menu through an exported `AddMenu({ anchor, checks, full, onPick })` component (the drag itself is not simulated): it lists the checks by layer and "Decision", items are disabled when `full`, picking calls `onPick` with the check or `"decision"`. And a test of the pure helper `placeBlock(def, from, pick, checks)` returning `{ def, id }` equal to `addCheck` or `addDecision`.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement** `AddMenu`, `placeBlock` and wire `onConnectEnd`.
- [ ] **Step 4: Run, expect PASS.** Commit `feat(ui): add a block from the graph canvas`.

### Task 5: In the editor, docs, whole suite

**Files:** Modify `components/WorkflowEditor.tsx`, `docs/components/backend/workflows.md`; Test `pages/__tests__/WorkflowEditorPage.test.tsx`, `pages/__tests__/WorkflowEditorPage.a11y.test.tsx`

**Interfaces:**
- Consumes: `FlowCanvas` as above.
- Produces: a `ToggleButtonGroup` named "View" with "Steps" (default) and "Graph" above the left column; Graph shows the canvas in place of the step list and widens the left column (`2fr 1fr`); the selection, the settings panel and the problem list are shared; `onRefused` shows the reason as a warning snackbar.

- [ ] **Step 1: Write the failing tests:** switching to Graph shows the region "Workflow graph" and hides the list "Steps"; selecting a box shows its settings; adding a check from the list while on Graph adds a box; a shipped workflow on Graph cannot be edited (the "Copy to edit" alert still shows); the a11y test names every control with Graph on and the switch reachable by Tab.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement** the switch in `WorkflowEditor`. Add to the docs section "The editor page" a bullet on the graph (automatic layout, what a drag does, dashed arrow to End, list as the keyboard path) and remove "a drawn graph" from "Not there yet".
- [ ] **Step 4: Run** `ww test frontend` (whole), then lint and types: `docker run --rm -v "$PWD/suspicious-ui:/work" -w /work ways/toolchain:$(cat ~/ways-of-working/env/toolchain/VERSION) bash -c "pnpm install --frozen-lockfile && pnpm lint && pnpm exec tsc -b"`. Expected: all green, no lint error.
- [ ] **Step 5: Commit** `feat(ui): show the workflow as a graph in the editor`.
