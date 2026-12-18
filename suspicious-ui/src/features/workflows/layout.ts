import type { Definition } from "./model";
import { order, startId, waysOf } from "./model";

export const COLUMN_WIDTH = 280;
const GAP = 28;

/** How tall a box is: a title and one line for each way out. */
export const nodeHeight = (ways: number) => 48 + 22 * ways;

type Place = { x: number; y: number };

/**
 * Where each block sits: its column is the longest path from the start, its row is its place among the blocks of that
 * column in flow order. The end block is alone in the last column. A loop (the server reports it as a problem) or a
 * draft without a start block falls back to one column in flow order.
 */
export function layout(def: Definition): Record<string, Place> {
  const flow = order(def);
  if (flow.length === 0) return {};
  const start = startId(def);
  const column = start ? columns(def, start) : null;
  const height = (id: string) => nodeHeight(waysOf(def.blocks[id]).length);
  if (!column) {
    let y = 0;
    return Object.fromEntries(flow.map((id) => { const at = { x: 0, y }; y += height(id) + GAP; return [id, at]; }));
  }

  const end = flow.find((id) => def.blocks[id].type === "end");
  const others = flow.filter((id) => id !== end);
  const last = Math.max(0, ...others.map((id) => column.get(id) ?? 0));
  // blocks no path from the start reaches are put in the last column, below the others
  for (const id of others) if (!column.has(id)) column.set(id, last);
  const used = new Map<number, number>();
  const at: Record<string, Place> = {};
  for (const id of others) {
    const c = column.get(id) as number;
    const y = used.get(c) ?? 0;
    used.set(c, y + height(id) + GAP);
    at[id] = { x: c * COLUMN_WIDTH, y };
  }
  if (end) at[end] = { x: (last + 1) * COLUMN_WIDTH, y: 0 };
  return at;
}

/** Longest path from the start, or null when the blocks it reaches contain a loop (Kahn's algorithm). */
function columns(def: Definition, start: string): Map<string, number> | null {
  const next = new Map<string, string[]>();
  for (const l of def.links) if (def.blocks[l.from] && def.blocks[l.to]) next.set(l.from, [...(next.get(l.from) ?? []), l.to]);
  const reached = new Set([start]);
  for (const todo = [start]; todo.length; ) for (const to of next.get(todo.pop() as string) ?? []) if (!reached.has(to)) { reached.add(to); todo.push(to); }
  const incoming = new Map<string, number>([...reached].map((id) => [id, 0]));
  for (const id of reached) for (const to of next.get(id) ?? []) incoming.set(to, (incoming.get(to) ?? 0) + 1);
  const column = new Map<string, number>([[start, 0]]);
  const ready = [...reached].filter((id) => incoming.get(id) === 0);
  let done = 0;
  while (ready.length) {
    const id = ready.shift() as string;
    done++;
    for (const to of next.get(id) ?? []) {
      column.set(to, Math.max(column.get(to) ?? 0, (column.get(id) ?? 0) + 1));
      incoming.set(to, (incoming.get(to) as number) - 1);
      if (incoming.get(to) === 0) ready.push(to);
    }
  }
  return done === reached.size ? column : null;
}
