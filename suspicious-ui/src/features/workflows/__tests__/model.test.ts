import { describe, expect, it } from "vitest";
import { addBranch, addCheck, addDecision, earlierOutputs, order, removeBlock, removeBranch, setLink, updateBranch, waysOf,
  type Definition, type Outputs } from "../model";

const base = (): Definition => ({
  blocks: { start: { type: "start" }, a: { type: "check", check: "base.lists" }, end: { type: "end" } },
  links: [{ from: "start", way: "next", to: "a" }, { from: "a", way: "done", to: "end" }],
});
const outputs: Outputs = { "base.lists": { deny_listed: "bool" }, "base.headers": { spf_fail: "bool" } };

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

describe("renaming a branch", () => {
  const two = (): Definition => ({
    blocks: {
      start: { type: "start" }, a: { type: "check", check: "base.lists" }, d: { type: "decision", branches: [
        { way: "yes", join: "all", conditions: [] }, { way: "x", join: "all", conditions: [] }] },
      p: { type: "end" }, q: { type: "end" }, end: { type: "end" },
    },
    links: [{ from: "d", way: "yes", to: "p" }, { from: "d", way: "x", to: "q" }],
  });

  it("refuses a name another branch or otherwise already has, so links never merge", () => {
    const before = two();
    expect(updateBranch(before, "d", 1, { way: "yes" })).toEqual(before);
    expect(updateBranch(before, "d", 1, { way: "otherwise" })).toEqual(before);
    expect(updateBranch(before, "d", 1, { way: "" })).toEqual(before);
  });

  it("renames only the link of that branch", () => {
    const after = updateBranch(two(), "d", 1, { way: "yes_strong" });
    expect(after.links).toEqual([{ from: "d", way: "yes", to: "p" }, { from: "d", way: "yes_strong", to: "q" }]);
  });
});
