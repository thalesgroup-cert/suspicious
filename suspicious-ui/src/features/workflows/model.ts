/**
 * The definition of a workflow as the backend stores it, and the edits the editor makes to it.
 * Every function is pure: it returns a new definition and never changes its input.
 */

export type Condition = {
  block: string;
  output: string;
  op: string;
  value: unknown;
  over?: string;
};

export type Branch = { way: string; join: "all" | "any"; conditions: Condition[] };

export type Block =
  | { type: "start" }
  | { type: "end" }
  | { type: "check"; check: string; label?: string; required?: boolean; field?: string; pattern?: string }
  | { type: "decision"; label?: string; branches: Branch[] };

export type Link = { from: string; way: string; to: string };
export type Definition = { blocks: Record<string, Block>; links: Link[] };
export type Outputs = Record<string, Record<string, "bool" | "int" | "str">>;

const CHECK_WAYS = ["done", "no_data", "failed"];
const OTHERWISE = "otherwise";

const copy = (def: Definition): Definition => structuredClone(def);

export function waysOf(block: Block | undefined): string[] {
  if (!block || block.type === "end") return [];
  if (block.type === "start") return ["next"];
  if (block.type === "check") return CHECK_WAYS;
  return [...block.branches.map((b) => b.way), OTHERWISE];
}

export function targetOf(def: Definition, id: string, way: string): string | null {
  return def.links.find((l) => l.from === id && l.way === way)?.to ?? null;
}

/** Block ids in flow order: start first, every block after the ones that lead to it, unreachable blocks last. */
export function order(def: Definition): string[] {
  const start = Object.keys(def.blocks).find((id) => def.blocks[id].type === "start");
  const seen = new Set<string>();
  const post: string[] = [];
  const visit = (id: string) => {
    if (seen.has(id) || !def.blocks[id]) return;
    seen.add(id);
    // the first link of a block is visited last, so it comes first in the reversed order
    for (const link of def.links.filter((l) => l.from === id).reverse()) visit(link.to);
    post.push(id);
  };
  if (start) visit(start);
  const flow = post.reverse();
  const end = Object.keys(def.blocks).find((id) => def.blocks[id].type === "end");
  if (end && !seen.has(end)) {
    seen.add(end);
    flow.push(end);
  }
  return [...flow, ...Object.keys(def.blocks).filter((id) => !seen.has(id))];
}

/** The id of the start block, found by its type: a draft made elsewhere may call it anything. */
export function startId(def: Definition): string | null {
  return Object.keys(def.blocks).find((id) => def.blocks[id].type === "start") ?? null;
}

export function setLink(def: Definition, id: string, way: string, to: string | null): Definition {
  const next = copy(def);
  const at = next.links.findIndex((l) => l.from === id && l.way === way);
  if (to === null) {
    if (at >= 0) next.links.splice(at, 1);
  } else if (at >= 0) {
    next.links[at].to = to;
  } else {
    next.links.push({ from: id, way, to });
  }
  return next;
}

function freeId(def: Definition, wanted: string): string {
  let id = wanted;
  for (let n = 2; def.blocks[id]; n++) id = `${wanted}_${n}`;
  return id;
}

function insertAfter(def: Definition, from: { id: string; way: string }, id: string, block: Block, outWay: string) {
  const old = targetOf(def, from.id, from.way);
  let next = copy(def);
  next.blocks[id] = block;
  next = setLink(next, from.id, from.way, id);
  return old ? setLink(next, id, outWay, old) : next;
}

export function addCheck(
  def: Definition,
  check: string,
  label: string,
  from: { id: string; way: string },
): { def: Definition; id: string } {
  const id = freeId(def, check.replace(/^base\./, "").replace(/\W+/g, "_") || "check");
  return { def: insertAfter(def, from, id, { type: "check", check, label }, "done"), id };
}

export function addDecision(def: Definition, from: { id: string; way: string }): { def: Definition; id: string } {
  const id = freeId(def, "decision");
  const block: Block = { type: "decision", branches: [{ way: "yes", join: "all", conditions: [] }] };
  return { def: insertAfter(def, from, id, block, OTHERWISE), id };
}

/**
 * A new block put on a line of the graph. The line stands for the whole path, so the ways that followed `done` move with
 * it, and a new check passes all of its ways on: nothing skips the new step, and it does not end the run.
 */
export function addOnArrow(
  def: Definition,
  from: { id: string; way: string },
  pick: { key: string; label: string } | "decision",
): { def: Definition; id: string } {
  const old = targetOf(def, from.id, from.way);
  const added = pick === "decision" ? addDecision(def, from) : addCheck(def, pick.key, pick.label, from);
  let next = added.def;
  if (from.way === "done" && def.blocks[from.id].type === "check") {
    for (const way of ["no_data", "failed"]) {
      if (targetOf(def, from.id, way) === old) next = setLink(next, from.id, way, added.id);
    }
  }
  if (pick !== "decision" && old) for (const way of ["no_data", "failed"]) next = setLink(next, added.id, way, old);
  return { def: next, id: added.id };
}

export function removeBlock(def: Definition, id: string): Definition {
  const block = def.blocks[id];
  if (!block || block.type === "start" || block.type === "end") return def;
  // Only the main way (the first) carries the flow on: if it ends the run, what led here now ends it too.
  const onward = targetOf(def, id, waysOf(block)[0]);
  const next = copy(def);
  delete next.blocks[id];
  next.links = next.links
    .filter((l) => l.from !== id)
    .flatMap((l) => (l.to !== id ? [l] : onward ? [{ ...l, to: onward }] : []));
  return next;
}

export function updateBlock(def: Definition, id: string, patch: Record<string, unknown>): Definition {
  const next = copy(def);
  next.blocks[id] = { ...next.blocks[id], ...patch } as Block;
  return next;
}

function branchesOf(def: Definition, id: string): Branch[] {
  const block = def.blocks[id];
  return block?.type === "decision" ? block.branches : [];
}

export function addBranch(def: Definition, id: string): Definition {
  const taken = new Set(branchesOf(def, id).map((b) => b.way));
  let way = "yes";
  for (let n = branchesOf(def, id).length + 1; taken.has(way); n++) way = `branch ${n}`;
  const next = copy(def);
  branchesOf(next, id).push({ way, join: "all", conditions: [] });
  return next;
}

/** A branch name must be filled, not "otherwise", and not used by another branch of the same decision. */
export function nameFree(def: Definition, id: string, index: number, way: string): boolean {
  return way.trim() !== "" && way !== OTHERWISE && !branchesOf(def, id).some((b, i) => i !== index && b.way === way);
}

export function updateBranch(def: Definition, id: string, index: number, patch: Partial<Branch>): Definition {
  const old = branchesOf(def, id)[index];
  if (!old) return def;
  if (patch.way !== undefined && patch.way !== old.way && !nameFree(def, id, index, patch.way)) return def;
  const next = copy(def);
  branchesOf(next, id)[index] = { ...old, ...patch };
  if (patch.way !== undefined && patch.way !== old.way) {
    const link = next.links.find((l) => l.from === id && l.way === old.way);
    if (link) link.way = patch.way;
  }
  return next;
}

export function removeBranch(def: Definition, id: string, index: number): Definition {
  const old = branchesOf(def, id)[index];
  if (!old) return def;
  const next = copy(def);
  branchesOf(next, id).splice(index, 1);
  next.links = next.links.filter((l) => !(l.from === id && l.way === old.way));
  return next;
}

/** The outputs a condition on `id` may read: those of the checks that come before it in the flow. */
export function earlierOutputs(
  def: Definition,
  id: string,
  outputs: Outputs,
): { block: string; label: string; output: string; type: string }[] {
  const before = new Set<string>();
  const todo = [id];
  while (todo.length) {
    const current = todo.pop() as string;
    for (const link of def.links) {
      if (link.to === current && !before.has(link.from)) {
        before.add(link.from);
        todo.push(link.from);
      }
    }
  }
  return order(def)
    .filter((b) => before.has(b))
    .flatMap((b) => {
      const block = def.blocks[b];
      if (block.type !== "check") return [];
      return Object.entries(outputs[block.check] ?? {}).map(([output, type]) => ({
        block: b,
        label: block.label || b,
        output,
        type,
      }));
    });
}
