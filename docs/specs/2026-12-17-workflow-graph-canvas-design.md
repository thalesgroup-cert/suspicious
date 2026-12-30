# Workflow graph canvas (part 2c): design

Status: design, awaiting approval. Parent: [analysis workflows design](2026-12-14-analysis-workflows-design.md), "Pages".

## Intent

The editor edits a workflow as a list of steps. The parent spec also wants the graph in the middle: a picture of the
flow that can be edited by dragging. This adds it. The list stays, because the spec requires that everything the graph
does can be done from a list with the keyboard.

## Goals

- Show the draft as a graph, left to right, one box per block and one arrow per link, always laid out automatically.
- Edit on the canvas what the list edits today: connect a way to a block, remove a link, add a check or decision on a
  way, remove a block, select a block (it opens in the existing settings panel).
- Show what is true: a way with no link goes to the end block, so it is drawn as a dashed arrow to End. A block with
  problems is marked.
- No change to the backend or to the saved definition.

## Non-goals

- Positions chosen by the user and saved. Boxes cannot be dragged. (A saved layout would make moving a box a new
  version.)
- Greying of connectors that are off and the "sends outside" note: part 3.
- A minimap, copy and paste, multi-select, undo.

## Approaches

1. **Hand-written layered layout with `@xyflow/react` (chosen).** One new dependency. Column = longest path from the
   start, row = order inside the column. About 60 lines of pure, tested code.
2. `@xyflow/react` plus `dagre` or `elkjs`: fewer crossings on large flows, a second dependency (`elkjs` is about 1 MB
   and asynchronous). The cap is 60 blocks, so not needed now; the layout function can be swapped later.
3. A canvas drawn in SVG by hand: no dependency, but dragging, connecting, zoom and focus would be rebuilt. The parent
   spec names `@xyflow/react`.

## Design

- **Dependency:** `@xyflow/react` 13.1.0, pinned exactly like the other dependencies (MIT, React 18 or later).
- **Pure code**, in `features/workflows/`:
  - `layout.ts`: `layout(def)` returns a position for every block. A loop (the server reports it as a problem) falls
    back to the order of `order(def)` in one column.
  - `flow.ts`: `toFlow(def, problems, checks)` returns the nodes and edges; each way of a block is a handle and has
    its own arrow, with an implicit dashed arrow to End when it has no link. `connect(def, connection)` returns the
    new definition (using `setLink`) or a refusal: from End, to Start, to itself, or one that would make a loop.
- **Component** `components/FlowCanvas.tsx`, shown beside the step list with a switch "Steps | Graph". Selection is the
  editor's own, so the settings panel and the list follow the canvas and the other way round.
  - Nodes are not draggable and are keyboard focusable; Enter selects. Delete removes the selected block (not Start or
    End) or the selected arrow's link.
  - Dragging from a way's handle onto a block connects it. Dropping it on empty canvas opens a menu "Add a check /
    Add a decision here" that uses the same functions as the list (`addCheck`, `addDecision`).
  - A shipped workflow is read only: no connecting, no deleting.
  - Labels and notes are drawn as plain text only.
  - The canvas has an accessible name and says that the steps list does the same with the keyboard.
- **Layout of the page:** with Graph on, the canvas takes the left and middle, the settings stay on the right.

## Testing

- `layout.test.ts`: columns by longest path, rows stable, a loop does not hang, an unreachable block still gets a place.
- `flow.test.ts`: nodes, edges, the implicit End arrow, problems marked, and every refusal of `connect`.
- `FlowCanvas.test.tsx`: boxes show their labels, a click selects, Delete on a block removes it, a shipped workflow
  cannot be changed, the accessible names.
- The drag gesture itself (dragging a handle with a mouse) is not simulated by the test tools. It is checked by hand;
  everything it calls is unit-tested.

## Left to the builder

Box size and spacing, colours (from the theme), which controls the zoom toolbar shows, the exact wording of menu items.
