import { describe, expect, it } from "vitest";

import type { CheckInfo } from "../api";
import { WAY_COLOUR, connect, toFlow } from "../flow";
import { addDecision, setLink, waysOf } from "../model";
import type { Definition } from "../model";

const checks: CheckInfo[] = [{ key: "base.lists", label: "Lists", layer: "base", outputs: { deny_listed: "bool" } }];
const chk = { type: "check", check: "base.lists" } as const;

const def = (): Definition => ({
  blocks: { start: { type: "start" }, a: { ...chk, required: true }, b: chk, end: { type: "end" } },
  links: [{ from: "start", way: "next", to: "a" }, { from: "a", way: "done", to: "b" }, { from: "b", way: "done", to: "end" }],
});

describe("toFlow with a tried run", () => {
  const trace = [
    { block: "a", way: "done", status: "done", points: 3, duration_ms: 5 },
    { block: "end", way: "", status: "", points: 0, duration_ms: 0 },
  ];

  it("gives each block the run went through its way, points and time, and marks the others not reached", () => {
    const { nodes } = toFlow(def(), [], checks, trace);
    const by = Object.fromEntries(nodes.map((n) => [n.id, n.data]));
    expect(by.a.trace).toEqual(trace[0]);
    expect(by.a.skipped).toBe(false);
    expect(by.b.trace).toBeNull();
    expect(by.b.skipped).toBe(true);
    expect(by.start.skipped).toBe(false); // every run starts there, though the server does not list it
  });

  it("draws the way taken in colour and thick, the others faint", () => {
    const { edges } = toFlow(def(), [], checks, trace);
    const style = (id: string) => edges.find((e) => e.id === id)?.style;
    expect(style("a:done")).toMatchObject({ strokeWidth: 3 });
    expect(style("a:done")?.stroke).toBeTruthy();
    expect(style("b:done")).toMatchObject({ opacity: 0.35 });
  });

  it("marks the arrow of the way taken, and no other", () => {
    const { edges } = toFlow(def(), [], checks, trace);
    expect(edges.filter((e) => e.data?.taken).map((e) => e.id).sort()).toEqual(["a:done", "start:next"]);
  });

  it("marks nothing without a run", () => {
    const { nodes, edges } = toFlow(def(), [], checks);
    expect(nodes.every((n) => n.data.trace === undefined && !n.data.skipped)).toBe(true);
    expect(edges.some((e) => e.data?.taken)).toBe(false);
  });
});

describe("toFlow", () => {
  it("makes one node per block, labelled, with its ways and problem count", () => {
    const { nodes } = toFlow(def(), [{ block: "a", message: "x" }, { block: "a", message: "y" }], checks);
    expect(nodes.map((n) => n.id).sort()).toEqual(["a", "b", "end", "start"]);
    const a = nodes.find((n) => n.id === "a")!;
    expect(a.data).toMatchObject({ label: "Lists", kind: "check", ways: ["done", "no_data", "failed"], problems: 2, required: true });
    expect(nodes.every((n) => n.draggable === false && n.type === "block")).toBe(true);
  });

  it("lets only checks and decisions be deleted", () => {
    const d = addDecision(def(), { id: "a", way: "done" });
    const { nodes } = toFlow(d.def, [], checks);
    const deletable = Object.fromEntries(nodes.map((n) => [n.id, n.deletable]));
    expect(deletable).toMatchObject({ start: false, end: false, a: true, b: true, [d.id]: true });
  });

  it("draws every link, and a dashed undeletable arrow to End for each way with no link", () => {
    const { edges } = toFlow(def(), [], checks);
    const real = edges.filter((e) => !e.data?.implicit);
    expect(real.map((e) => e.id).sort()).toEqual(["a:done", "b:done", "start:next"]);
    const implicit = edges.filter((e) => e.data?.implicit);
    expect(implicit.map((e) => e.id).sort()).toEqual(["a:failed:end", "a:no_data:end", "b:failed:end", "b:no_data:end"]);
    expect(implicit.every((e) => e.target === "end" && e.deletable === false && e.sourceHandle)).toBe(true);
    expect(edges.find((e) => e.id === "a:done")).toMatchObject({ source: "a", sourceHandle: "done", target: "b" });
  });

  it("covers every way of every block exactly once", () => {
    const d = addDecision(def(), { id: "a", way: "done" });
    const { edges } = toFlow(d.def, [], checks);
    const ways = Object.entries(d.def.blocks).filter(([, b]) => b.type !== "end")
      .flatMap(([id, b]) => waysOf(b).map((w) => `${id}:${w}`));
    expect(edges.map((e) => `${e.source}:${e.sourceHandle}`).sort()).toEqual(ways.sort());
  });

  it("draws no implicit arrows when there is no end block", () => {
    const d = def();
    delete d.blocks.end;
    d.links = d.links.filter((l) => l.to !== "end");
    expect(toFlow(d, [], checks).edges.some((e) => e.data?.implicit)).toBe(false);
  });
});

describe("connect", () => {
  it("makes the link with setLink", () => {
    const r = connect(def(), { source: "a", sourceHandle: "failed", target: "b" });
    expect(r).toEqual({ def: setLink(def(), "a", "failed", "b") });
  });

  it("allows replacing the link of a way, even to a block that led to its old target", () => {
    const r = connect(def(), { source: "a", sourceHandle: "done", target: "end" });
    expect("def" in r && r.def.links.find((l) => l.from === "a" && l.way === "done")?.to).toBe("end");
  });

  it.each([
    ["from End", { source: "end", sourceHandle: "done", target: "a" }, "End has no way out."],
    ["to Start", { source: "a", sourceHandle: "done", target: "start" }, "Nothing leads back to Start."],
    ["to itself", { source: "a", sourceHandle: "failed", target: "a" }, "A step cannot lead to itself."],
    ["without a way", { source: "a", sourceHandle: null, target: "b" }, "Pick a way to connect from."],
    ["making a loop", { source: "b", sourceHandle: "failed", target: "a" }, "That would make a loop."],
  ])("refuses a connection %s", (_name, c, reason) => {
    expect(connect(def(), c)).toEqual({ refused: reason });
  });
});

describe("toFlow, readable arrows", () => {
  const def: Definition = {
    blocks: { start: { type: "start" }, a: { type: "check", check: "base.lists" }, b: { type: "check", check: "base.lists" }, end: { type: "end" } },
    links: [{ from: "start", way: "next", to: "a" }, { from: "a", way: "done", to: "b" }, { from: "a", way: "failed", to: "b" },
      { from: "a", way: "no_data", to: "end" }],
  };
  const edge = (id: string) => toFlow(def, [], []).edges.find((e) => e.id === id)!;

  it("marks a no_data or failed way as quiet when it goes where done goes, linked or not", () => {
    expect(edge("a:failed").data?.quiet).toBe(true); // linked to the same step as done
    expect(edge("b:failed:end").data?.quiet).toBe(true); // unlinked, like done
    expect(edge("a:no_data").data?.quiet).toBeFalsy(); // goes somewhere else
    expect(edge("b:done:end").data?.quiet).toBeFalsy();
  });

  it("colours an arrow by its way, and the path of a tried run wins over that colour", () => {
    expect(edge("a:failed").style?.stroke).toBe(WAY_COLOUR.failed);
    expect(edge("a:no_data").style?.stroke).toBe(WAY_COLOUR.no_data);
    expect(edge("a:done").style?.stroke).toBeUndefined();
    const tried = toFlow(def, [], [], [{ block: "a", way: "failed", status: "failed", points: 0, duration_ms: 1 }]);
    expect(tried.edges.find((e) => e.id === "a:failed")!.style?.stroke).toBe("#1976d2");
  });
});
