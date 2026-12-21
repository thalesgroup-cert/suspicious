import * as React from "react";
import { Background, Controls, MiniMap, ReactFlow, type ReactFlowInstance, type Connection, type Edge, type EdgeChangeset, type Node, type NodeChangeset, type OnConnectEnd } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { Autocomplete, Box, TextField, useTheme } from "@mui/material";

import type { PathStop } from "@/features/investigation/api";

import type { CheckInfo, Problem } from "../api";
import { graphColours } from "../graphColours";
import { ensureContrast } from "@/shared/lib/contrast";
import { connect, placeBlock, toFlow, type BlockData } from "../flow";
import { COLUMN_WIDTH } from "../layout";
import type { Definition } from "../model";
import { stepLabel } from "../steps";
import { removeBlock, setLink } from "../model";
import AddEdge from "./AddEdge";
import AddMenu from "./AddMenu";
import BlockNode from "./BlockNode";

type Props = {
  definition: Definition;
  checks: CheckInfo[];
  problems: Problem[];
  selected: string;
  readOnly: boolean;
  maxBlocks: number;
  edit: (change: (d: Definition) => Definition, group?: string) => void;
  onSelect: (id: string) => void;
  onRefused: (reason: string) => void;
  /** The path of a tried run, drawn on the boxes and arrows; leave it out to show none. */
  trace?: PathStop[] | null;
};

const nodeTypes = { block: BlockNode };

/** Below this the box text is too small to read. */
const READABLE_ZOOM = 0.6;

/** Fit the whole workflow when it stays readable; otherwise open at Start and the steps after it, to be panned from there. */
async function fitReadably(it: ReactFlowInstance<Node<BlockData>, Edge>, nodes: Node<BlockData>[]) {
  await it.fitView({ minZoom: READABLE_ZOOM, maxZoom: 1 });
  if (it.getZoom() > READABLE_ZOOM + 0.001) return;
  const first = nodes.filter((n) => n.position.x <= 2 * COLUMN_WIDTH).map((n) => ({ id: n.id }));
  await it.fitView({ nodes: first, minZoom: READABLE_ZOOM, maxZoom: 1 });
}
const edgeTypes = { add: AddEdge };

/** The definition as a graph. It holds no copy: every edit goes through `edit`, and the picture is redrawn from the definition. */
export default function FlowCanvas({ definition, checks, problems, selected, readOnly, maxBlocks, edit, onSelect, onRefused, trace }: Props) {
  const theme = useTheme();
  const colours = graphColours(theme);
  const [edge, setEdge] = React.useState<string | null>(null);
  const [drop, setDrop] = React.useState<{ top: number; left: number; id: string; way: string } | null>(null);
  const root = React.useRef<HTMLDivElement>(null);
  // The canvas runs from where it starts to the bottom of the window, however much sits above it.
  const [top, setTop] = React.useState<number | null>(null);
  // measured after every render: anything above can change height, and setTop skips an unchanged value
  // eslint-disable-next-line react-hooks/exhaustive-deps
  React.useLayoutEffect(() => {
    if (root.current) setTop(root.current.getBoundingClientRect().top + window.scrollY);
  });
  React.useEffect(() => {
    const measure = () => { if (root.current) setTop(root.current.getBoundingClientRect().top + window.scrollY); };
    window.addEventListener("resize", measure);
    return () => window.removeEventListener("resize", measure);
  }, []);
  const instance = React.useRef<ReactFlowInstance<Node<BlockData>, Edge> | null>(null);
  const flow = React.useMemo(() => toFlow(definition, problems, checks, trace), [definition, problems, checks, trace]);
  const nodes: Node<BlockData>[] = React.useMemo(() => flow.nodes.map((n) => ({ ...n, selected: n.id === selected && !edge })), [flow, selected, edge]);
  const full = Object.keys(definition.blocks).length >= maxBlocks;
  const edges: Edge[] = React.useMemo(() => flow.edges.map((e) => {
    const quiet = !!e.data?.quiet;
    // no "+" on a duplicate way: it lies under the done arrow's own
    const add = readOnly || full || quiet ? undefined : {
      name: `Add a step between ${stepLabel(e.source, definition.blocks[e.source], checks)} and ${stepLabel(e.target, definition.blocks[e.target], checks)}`
        + (e.sourceHandle === "done" || e.sourceHandle === "next" ? "" : ` on ${e.sourceHandle}`),
      open: (top: number, left: number) => setDrop({ top, left, id: e.source, way: e.sourceHandle as string }),
    };
    return {
      ...e, type: "add", data: { ...e.data, add }, selected: e.id === edge,
      // the route colours are fixed; lift them off a canvas they would sink into
      ...(e.style?.stroke ? { style: { ...e.style, stroke: ensureContrast(e.style.stroke, colours.canvas, 3) } } : {}),
      hidden: quiet && e.source !== selected && e.id !== edge,
    };
  }), [flow, edge, selected, readOnly, full, definition, checks, colours.canvas]);

  const onNodesChange = (changes: NodeChangeset<Node<BlockData>>) => {
    for (const c of changes) if (c.type === "select" && c.selected) { setEdge(null); onSelect(c.id); }
  };
  const onEdgesChange = (changes: EdgeChangeset<Edge>) => {
    for (const c of changes) if (c.type === "select") setEdge((prev) => (c.selected ? c.id : prev === c.id ? null : prev));
  };
  const onConnect = (c: Connection) => {
    const result = connect(definition, c);
    if ("def" in result) edit(() => result.def);
    else onRefused(result.refused);
  };

  const onConnectEnd: OnConnectEnd = (event, state) => {
    // dropped on empty canvas, from a way: offer to put a new block there
    if (readOnly || state.toNode || !state.fromNode || !state.fromHandle?.id) return;
    const point = "changedTouches" in event ? event.changedTouches[0] : event;
    setDrop({ top: point.clientY, left: point.clientX, id: state.fromNode.id, way: state.fromHandle.id });
  };

  return (
    <Box sx={{ display: "flex", flexDirection: "column", gap: 1, minWidth: 0 }}>
      {/* above the canvas, not on it: there it would cover a step */}
      <Autocomplete size="small" sx={{ width: 260 }} options={nodes} value={null}
        blurOnSelect clearOnBlur getOptionLabel={(n) => n.data.label} getOptionKey={(n) => n.id}
        renderInput={(params) => <TextField {...params} label="Find a step" />}
        onChange={(_, found) => {
          if (!found) return;
          setEdge(null);
          onSelect(found.id);
          void instance.current?.fitView({ nodes: [{ id: found.id }], maxZoom: 1, duration: 300 });
        }} />
      <Box ref={root} role="region" aria-label="Workflow graph" sx={{ height: top === null ? "max(520px, calc(100vh - 280px))" : `max(420px, calc(100vh - ${Math.round(top)}px - 12px))`, border: 1, borderColor: "divider", borderRadius: 1,
        "& .react-flow": {
          "--xy-background-color": colours.canvas, "--xy-edge-stroke": colours.line,
          "--xy-minimap-background-color": colours.map, "--xy-minimap-node-background-color": colours.box,
        },
      }}>
        <ReactFlow
          nodes={nodes} edges={edges} nodeTypes={nodeTypes} edgeTypes={edgeTypes} minZoom={0.1} forceColorMode={theme.palette.mode}
          nodesDraggable={false} nodesConnectable={!readOnly} deleteKeyCode={readOnly ? null : "Delete"}
          onInit={(it) => { instance.current = it; void fitReadably(it, flow.nodes); }}
          onNodesChange={onNodesChange} onEdgesChange={onEdgesChange} onConnect={onConnect} onConnectEnd={onConnectEnd}
          isValidConnection={() => true /* the reason for a refusal is shown by onRefused, not hidden by the cursor */}
          // the key is heard on the whole page: only act when the focus is on the canvas or on nothing, not on a settings control
          onBeforeDelete={async (found) => {
            const at = document.activeElement;
            return !at || at === document.body || !!root.current?.contains(at) ? found : false;
          }}
          onDelete={({ nodes: gone, edges: cut }) => {
            const ids = new Set(gone.map((n) => n.id));
            for (const n of gone) edit((d) => removeBlock(d, n.id));
            // arrows that touch a removed block went with it: only the others are links to cut
            for (const e of cut) {
              if (ids.has(e.source) || ids.has(e.target) || e.data?.implicit || !e.sourceHandle) continue;
              edit((d) => setLink(d, e.source, e.sourceHandle as string, null));
            }
          }}
          proOptions={{ hideAttribution: true }}
        >
          <Background />
          <Controls showInteractive={false} />
          <MiniMap pannable zoomable ariaLabel="Map of the workflow" style={{ width: 150, height: 100 }} />
        </ReactFlow>
        <AddMenu anchor={drop && { top: drop.top, left: drop.left }} checks={checks} full={full}
          onClose={() => setDrop(null)}
          onPick={(pick) => {
            if (!drop) return;
            const from = { id: drop.id, way: drop.way };
            const added = placeBlock(definition, from, pick, checks);
            edit(() => added.def);
            onSelect(added.id);
            setDrop(null);
          }} />
      </Box>
    </Box>
  );
}
