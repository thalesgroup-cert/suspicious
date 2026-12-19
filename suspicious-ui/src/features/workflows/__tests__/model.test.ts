import { describe, expect, it } from "vitest";
import { addBranch, addCheck, addDecision, earlierOutputs, order, removeBlock, removeBranch, setLink, startId, updateBranch, waysOf,
  type Definition, type Outputs } from "../model";
import { targetOf } from "../model";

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

describe("removing a check whose main way ends the run", () => {
  it("does not send the flow down its failure way", () => {
    const def: Definition = {
      blocks: { start: { type: "start" }, c: { type: "check", check: "base.lists" }, alert: { type: "end" }, end: { type: "end" } },
      links: [{ from: "start", way: "next", to: "c" }, { from: "c", way: "failed", to: "alert" }],
    };
    const after = removeBlock(def, "c");
    expect(after.links.filter((l) => l.to === "alert")).toEqual([]);
    expect(after.links.some((l) => l.to === "c")).toBe(false);
  });
});

describe("startId", () => {
  it("finds the start block by its type, whatever its id", () => {
    expect(startId({ blocks: { begin: { type: "start" }, x: { type: "end" } }, links: [] })).toBe("begin");
  });
  it("is null when there is no start block", () => {
    expect(startId({ blocks: {}, links: [] })).toBeNull();
  });
});

describe("adding a step on a line", () => {
  const line = (): Definition => ({
    blocks: { start: { type: "start" }, a: { type: "check", check: "base.lists" }, b: { type: "check", check: "base.lists" }, end: { type: "end" } },
    links: [{ from: "start", way: "next", to: "a" }, { from: "a", way: "done", to: "b" }, { from: "a", way: "no_data", to: "b" },
      { from: "a", way: "failed", to: "end" }],
  });
  const pick = { key: "base.headers", label: "Headers", layer: "base", outputs: {} };

  it("takes along the ways that went with done, and the new check passes all of its ways on", () => {
    const { def, id } = addCheck(line(), pick.key, pick.label, { id: "a", way: "done" });
    expect(targetOf(def, "a", "done")).toBe(id);
    expect(targetOf(def, "a", "no_data")).toBe(id);
    expect(targetOf(def, "a", "failed")).toBe("end"); // went elsewhere: left alone
    for (const way of ["done", "no_data", "failed"]) expect(targetOf(def, id, way)).toBe("b");
  });

  it("moves only the way it was put on when that way is not done", () => {
    const { def, id } = addCheck(line(), pick.key, pick.label, { id: "a", way: "failed" });
    expect(targetOf(def, "a", "failed")).toBe(id);
    expect(targetOf(def, "a", "done")).toBe("b");
  });

  it("puts a decision on a line, with its otherwise way going on", () => {
    const { def, id } = addDecision(line(), { id: "a", way: "done" });
    expect(targetOf(def, "a", "no_data")).toBe(id);
    expect(targetOf(def, id, "otherwise")).toBe("b");
  });
});
