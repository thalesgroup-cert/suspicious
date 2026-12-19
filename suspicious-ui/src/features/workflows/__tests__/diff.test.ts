import { describe, it, expect } from "vitest";

import { diff } from "../diff";
import type { Definition } from "../model";

const base = (): Definition => ({
  blocks: {
    start: { type: "start" },
    lists: { type: "check", check: "base.lists", label: "Lists" },
    headers: { type: "check", check: "base.headers" },
    end: { type: "end" },
  },
  links: [
    { from: "start", way: "next", to: "lists" },
    { from: "lists", way: "done", to: "headers" },
    { from: "headers", way: "done", to: "end" },
  ],
});

describe("diff", () => {
  it("is empty for equal definitions", () => {
    expect(diff(base(), base())).toEqual({ added: [], removed: [], changed: [], linksAdded: [], linksRemoved: [] });
  });

  it("names the field that changed", () => {
    const after = base();
    (after.blocks.lists as { required?: boolean }).required = true;
    expect(diff(base(), after).changed).toEqual([{ id: "Lists", what: ["required"] }]);
  });

  it("treats a missing required as false", () => {
    const after = base();
    (after.blocks.lists as { required?: boolean }).required = false;
    expect(diff(base(), after).changed).toEqual([]);
  });

  it("lists an added check and a removed one", () => {
    const after = base();
    after.blocks.sender = { type: "check", check: "base.sender" };
    delete after.blocks.headers;
    const d = diff(base(), after);
    expect(d.added).toEqual(["sender"]);
    expect(d.removed).toEqual(["headers"]);
  });

  it("puts a rerouted link in both link lists, by label", () => {
    const after = base();
    after.links[1] = { from: "lists", way: "done", to: "end" };
    const d = diff(base(), after);
    expect(d.linksRemoved).toEqual(["Lists on done goes to headers"]);
    expect(d.linksAdded).toEqual(["Lists on done goes to End"]);
  });

  it("names a changed decision by its branches", () => {
    const before = base();
    before.blocks.d = { type: "decision", branches: [{ way: "yes", join: "all", conditions: [] }] };
    const after = structuredClone(before);
    (after.blocks.d as { branches: { join: string }[] }).branches[0].join = "any";
    expect(diff(before, after).changed).toEqual([{ id: "d", what: ["branches"] }]);
  });
});

describe("diff, text pattern", () => {
  it("names a changed pattern and part of the mail", () => {
    const def = (field: string, pattern: string) =>
      ({ blocks: { a: { type: "check" as const, check: "base.regex", field, pattern } }, links: [] });
    expect(diff(def("subject", "a"), def("body", "b")).changed).toEqual([{ id: "a", what: ["field", "pattern"] }]);
  });
});
