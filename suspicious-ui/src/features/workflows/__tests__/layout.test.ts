import { describe, expect, it } from "vitest";

import { COLUMN_WIDTH, layout, nodeHeight } from "../layout";
import { order } from "../model";
import type { Definition } from "../model";

const chk = { type: "check", check: "base.lists" } as const;
const col = (p: { x: number }) => p.x / COLUMN_WIDTH;
const row = (p: { y: number }) => p.y;

const diamond = (): Definition => ({
  blocks: { start: { type: "start" }, a: chk, b: chk, c: chk, end: { type: "end" } },
  links: [
    { from: "start", way: "next", to: "a" }, { from: "a", way: "done", to: "c" },
    { from: "a", way: "failed", to: "b" }, { from: "b", way: "done", to: "c" },
    { from: "c", way: "done", to: "end" },
  ],
});

describe("layout", () => {
  it("puts a block one column after the furthest block that leads to it", () => {
    const p = layout(diamond());
    expect([p.start, p.a, p.b, p.c].map(col)).toEqual([0, 1, 2, 3]);
  });

  it("gives blocks in the same column different rows, in flow order", () => {
    const def = diamond();
    def.links = [
      { from: "start", way: "next", to: "a" }, { from: "a", way: "done", to: "c" }, { from: "a", way: "failed", to: "b" },
      { from: "b", way: "done", to: "end" }, { from: "c", way: "done", to: "end" },
    ];
    const p = layout(def);
    expect(col(p.b)).toBe(col(p.c));
    expect(row(p.b)).not.toBe(row(p.c));
    const flow = order(def);
    expect(flow.indexOf("c") < flow.indexOf("b")).toBe(row(p.c) < row(p.b));
  });

  it("keeps the end block alone in the last column", () => {
    const p = layout(diamond());
    const others = Object.entries(p).filter(([id]) => id !== "end").map(([, v]) => col(v));
    expect(col(p.end)).toBe(Math.max(...others) + 1);
  });

  it("lays out a loop without hanging, one block per place", () => {
    const def = diamond();
    def.links.push({ from: "b", way: "failed", to: "a" });
    const p = layout(def);
    expect(Object.keys(p).sort()).toEqual(["a", "b", "c", "end", "start"]);
    expect(new Set(Object.values(p).map((v) => `${v.x},${v.y}`)).size).toBe(5);
  });

  it("places an unreachable block apart from every other", () => {
    const def = diamond();
    def.blocks.lost = chk;
    const p = layout(def);
    expect(new Set(Object.values(p).map((v) => `${v.x},${v.y}`)).size).toBe(6);
  });

  it("returns nothing for an empty definition and places a draft with no start block", () => {
    expect(layout({ blocks: {}, links: [] })).toEqual({});
    const p = layout({ blocks: { a: chk, end: { type: "end" } }, links: [{ from: "a", way: "done", to: "end" }] });
    expect(new Set(Object.values(p).map((v) => `${v.x},${v.y}`)).size).toBe(2);
  });

  it("never lets two boxes in a column overlap, even for a decision with many branches", () => {
    const def = diamond();
    def.blocks.d = { type: "decision", branches: Array.from({ length: 8 }, (_, n) => ({ way: `w${n}`, join: "all" as const, conditions: [] })) };
    def.links = [
      { from: "start", way: "next", to: "a" }, { from: "a", way: "done", to: "d" }, { from: "a", way: "failed", to: "b" },
      { from: "b", way: "done", to: "c" }, { from: "d", way: "w0", to: "c" }, { from: "c", way: "done", to: "end" },
    ];
    const p = layout(def);
    const column = Object.entries(p).filter(([, v]) => v.x === p.d.x).sort((x, y) => x[1].y - y[1].y);
    expect(column.length).toBeGreaterThan(1);
    column.slice(1).forEach(([, v], n) => {
      const [id, above] = column[n];
      expect(v.y).toBeGreaterThanOrEqual(above.y + nodeHeight(def.blocks[id].type === "decision" ? 9 : 3));
    });
  });

  it("places 60 blocks in a chain, all different", () => {
    const blocks: Definition["blocks"] = { start: { type: "start" }, end: { type: "end" } };
    const links: Definition["links"] = [];
    let prev = "start";
    for (let i = 0; i < 58; i++) {
      blocks[`c${i}`] = chk;
      links.push({ from: prev, way: prev === "start" ? "next" : "done", to: `c${i}` });
      prev = `c${i}`;
    }
    links.push({ from: prev, way: "done", to: "end" });
    const p = layout({ blocks, links });
    expect(Object.keys(p)).toHaveLength(60);
    expect(new Set(Object.values(p).map((v) => `${v.x},${v.y}`)).size).toBe(60);
  });
});
