import type { Block, Definition } from "./model";

export type Difference = {
  added: string[];
  removed: string[];
  changed: { id: string; what: string[] }[];
  linksAdded: string[];
  linksRemoved: string[];
};

/** A step by its label when it has one, else Start or End, else its id. */
function name(def: Definition, id: string): string {
  const block = def.blocks[id] as (Block & { label?: string }) | undefined;
  if (block?.type === "start") return "Start";
  if (block?.type === "end") return "End";
  return block && "label" in block && block.label ? block.label : id;
}

function fields(a: Block, b: Block): string[] {
  const x = a as Record<string, unknown>;
  const y = b as Record<string, unknown>;
  const same = (key: string) => JSON.stringify(x[key] ?? null) === JSON.stringify(y[key] ?? null);
  const out: string[] = [];
  if (a.type !== b.type) out.push("type");
  if (!same("check")) out.push("check");
  if (!same("field")) out.push("field");
  if (!same("pattern")) out.push("pattern");
  if (!!x.required !== !!y.required) out.push("required");
  if (!same("label")) out.push("label");
  if (!same("branches")) out.push("branches");
  return out;
}

const links = (def: Definition) => def.links.map((l) => `${name(def, l.from)} on ${l.way} goes to ${name(def, l.to)}`);

export function diff(before: Definition, after: Definition): Difference {
  const was = new Set(Object.keys(before.blocks));
  const now = new Set(Object.keys(after.blocks));
  const changed = [...now].filter((id) => was.has(id)).flatMap((id) => {
    const what = fields(before.blocks[id], after.blocks[id]);
    return what.length ? [{ id: name(after, id), what }] : [];
  });
  const oldLinks = links(before);
  const newLinks = links(after);
  return {
    added: [...now].filter((id) => !was.has(id)).map((id) => name(after, id)),
    removed: [...was].filter((id) => !now.has(id)).map((id) => name(before, id)),
    changed,
    linksAdded: newLinks.filter((l) => !oldLinks.includes(l)),
    linksRemoved: oldLinks.filter((l) => !newLinks.includes(l)),
  };
}
