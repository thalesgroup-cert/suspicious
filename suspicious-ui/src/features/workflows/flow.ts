import type { Edge, Node } from "@xyflow/react";

import type { PathStop } from "@/features/investigation/api";

import type { CheckInfo, Problem } from "./api";
import { layout } from "./layout";
import type { Definition } from "./model";
import { addCheck, addDecision, setLink, startId, waysOf } from "./model";
import { stepLabel } from "./steps";

const TAKEN = "#1976d2"; // the way a tried run took; readable on the light and the dark canvas
/** Arrow and port colour of the ways that are not the usual one; readable on both canvases. */
export const WAY_COLOUR: Record<string, string> = { no_data: "#ed6c02", failed: "#d32f2f" };

export type BlockData = {
  label: string;
  kind: "start" | "check" | "decision" | "end";
  ways: string[];
  problems: number;
  required: boolean;
  /** What a check looks at, in one line. */
  description?: string;
  /** What a tried run did here; undefined when no run is shown. */
  trace?: PathStop | null;
  skipped?: boolean;
  [key: string]: unknown;
};

/** The boxes and arrows of a definition. Every way of every block has one arrow: a way with no link runs to End, so it is drawn so. */
export function toFlow(def: Definition, problems: Problem[], checks: CheckInfo[], trace?: PathStop[] | null): { nodes: Node<BlockData>[]; edges: Edge[] } {
  const at = layout(def);
  const end = Object.keys(def.blocks).find((id) => def.blocks[id].type === "end");
  const stops = new Map((trace ?? []).map((s) => [s.block, s]));
  const first = startId(def);
  // the server does not list Start, but every run goes through it
  if (trace?.length && first && !stops.has(first)) stops.set(first, { block: first, way: "next", status: "", points: 0, duration_ms: 0 });
  const nodes = Object.entries(def.blocks).map(([id, block]): Node<BlockData> => ({
    id,
    type: "block",
    position: at[id] ?? { x: 0, y: 0 },
    draggable: false,
    deletable: block.type === "check" || block.type === "decision",
    data: {
      label: stepLabel(id, block, checks),
      kind: block.type,
      ways: waysOf(block),
      problems: problems.filter((p) => p.block === id).length,
      required: block.type === "check" && !!block.required,
      ...(block.type === "check" ? { description: checks.find((c) => c.key === block.check)?.description } : {}),
      ...(trace ? { trace: stops.get(id) ?? null, skipped: !stops.has(id) } : {}),
    },
  }));
  const edges: Edge[] = [];
  for (const [id, block] of Object.entries(def.blocks)) {
    const onDone = def.links.find((l) => l.from === id && l.way === "done")?.to ?? end;
    for (const way of waysOf(block)) {
      const link = def.links.find((l) => l.from === id && l.way === way);
      const taken = stops.get(id)?.way === way;
      const colour = block.type === "check" ? WAY_COLOUR[way] : undefined;
      // a check's no_data and failed usually go where done goes: those arrows only bury the graph until asked for
      const quiet = !!colour && !taken && (link?.to ?? end) === onDone;
      if (link && def.blocks[link.to]) {
        edges.push({
          id: `${id}:${way}`, source: id, sourceHandle: way, target: link.to,
          data: { quiet, ...(trace ? { taken } : {}) },
          ...(trace
            ? { style: taken ? { stroke: TAKEN, strokeWidth: 3 } : { stroke: colour, opacity: 0.35 } }
            : colour ? { style: { stroke: colour } } : {}),
        });
      } else if (end) {
        edges.push({
          id: `${id}:${way}:end`, source: id, sourceHandle: way, target: end, deletable: false,
          data: { implicit: true, taken, quiet },
          style: { stroke: taken ? TAKEN : colour, strokeDasharray: "5 4", opacity: trace && !taken ? 0.25 : 0.6 },
        });
      }
    }
  }
  return { nodes, edges };
}

/** Whether `to` can be reached from `from` over these links. */
function reaches(links: Definition["links"], from: string, to: string): boolean {
  const seen = new Set([from]);
  for (const todo = [from]; todo.length; ) {
    const id = todo.pop() as string;
    if (id === to) return true;
    for (const l of links) if (l.from === id && !seen.has(l.to)) { seen.add(l.to); todo.push(l.to); }
  }
  return false;
}

/** A connection dragged on the canvas, as the new definition, or the reason it is not allowed. */
export function connect(
  def: Definition,
  c: { source: string; sourceHandle: string | null; target: string },
): { def: Definition } | { refused: string } {
  const from = def.blocks[c.source];
  const to = def.blocks[c.target];
  if (!from || !to) return { refused: "That step does not exist." };
  if (from.type === "end") return { refused: "End has no way out." };
  if (to.type === "start" || c.target === startId(def)) return { refused: "Nothing leads back to Start." };
  if (c.source === c.target) return { refused: "A step cannot lead to itself." };
  const way = c.sourceHandle;
  if (!way || !waysOf(from).includes(way)) return { refused: "Pick a way to connect from." };
  const rest = def.links.filter((l) => !(l.from === c.source && l.way === way));
  if (reaches(rest, c.target, c.source)) return { refused: "That would make a loop." };
  return { def: setLink(def, c.source, way, c.target) };
}

/** A new check or decision put on a way, as `addCheck` and `addDecision` do it for the list. */
export function placeBlock(
  def: Definition,
  from: { id: string; way: string },
  pick: CheckInfo | "decision",
  _checks: CheckInfo[],
): { def: Definition; id: string } {
  return pick === "decision" ? addDecision(def, from) : addCheck(def, pick.key, pick.label, from);
}
