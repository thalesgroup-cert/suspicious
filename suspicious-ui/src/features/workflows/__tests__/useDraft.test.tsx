import { describe, expect, it, vi } from "vitest";
import { act, renderHook } from "@testing-library/react";

import type { Definition } from "../model";
import { useDraft } from "../useDraft";

const base = (): Definition => ({ blocks: { start: { type: "start" }, end: { type: "end" } }, links: [] });
const withLabel = (label: string) => (d: Definition): Definition => ({ ...d, links: [{ from: "start", way: "next", to: label }] });
const labelOf = (d: Definition) => d.links[0]?.to;

const open = () => renderHook(() => useDraft({ draft: base(), revision: 1 }));

describe("useDraft undo and redo", () => {
  it("has nothing to undo or redo when opened", () => {
    const { result } = open();
    expect([result.current.canUndo, result.current.canRedo]).toEqual([false, false]);
  });

  it("undoes an edit and redoes it", () => {
    const { result } = open();
    act(() => result.current.edit(withLabel("a")));
    act(() => result.current.edit(withLabel("b")));
    act(() => result.current.undo());
    expect(labelOf(result.current.definition)).toBe("a");
    expect([result.current.canUndo, result.current.canRedo]).toEqual([true, true]);
    act(() => result.current.redo());
    expect(labelOf(result.current.definition)).toBe("b");
  });

  it("is not dirty again once every edit is undone", () => {
    const { result } = open();
    act(() => result.current.edit(withLabel("a")));
    expect(result.current.dirty).toBe(true);
    act(() => result.current.undo());
    expect(result.current.dirty).toBe(false);
  });

  it("drops the redo steps when a new edit is made after an undo", () => {
    const { result } = open();
    act(() => result.current.edit(withLabel("a")));
    act(() => result.current.undo());
    act(() => result.current.edit(withLabel("c")));
    expect(result.current.canRedo).toBe(false);
  });

  it("forgets the history when the definition is replaced by the server's", () => {
    const { result } = open();
    act(() => result.current.edit(withLabel("a")));
    act(() => result.current.reset(base(), 2));
    expect([result.current.canUndo, result.current.canRedo]).toEqual([false, false]);
  });

  it("does nothing when asked to undo or redo with no history", () => {
    const { result } = open();
    act(() => result.current.undo());
    act(() => result.current.redo());
    expect(result.current.definition).toEqual(base());
  });

  it("keeps the last 100 steps", () => {
    const { result } = open();
    for (let n = 0; n < 130; n++) act(() => result.current.edit(withLabel(String(n))));
    for (let n = 0; n < 130; n++) act(() => result.current.undo());
    expect(labelOf(result.current.definition)).toBe("29"); // 130 edits, the 30 oldest steps are gone
  });

  describe("typing", () => {
    it("is one step for the edits of one field made in quick succession", () => {
      const { result } = open();
      for (const t of ["a", "ab", "abc"]) act(() => result.current.edit(withLabel(t), "label:x"));
      act(() => result.current.undo());
      expect(result.current.definition).toEqual(base());
      expect(result.current.canUndo).toBe(false);
    });

    it("is a new step for another field, or when the pause is long", () => {
      vi.useFakeTimers();
      try {
        const { result } = open();
        act(() => result.current.edit(withLabel("a"), "label:x"));
        act(() => result.current.edit(withLabel("b"), "label:y"));
        vi.advanceTimersByTime(2000);
        act(() => result.current.edit(withLabel("c"), "label:y"));
        act(() => result.current.undo());
        expect(labelOf(result.current.definition)).toBe("b");
        act(() => result.current.undo());
        expect(labelOf(result.current.definition)).toBe("a");
      } finally {
        vi.useRealTimers();
      }
    });

    it("starts a new step after an undo", () => {
      const { result } = open();
      act(() => result.current.edit(withLabel("a"), "label:x"));
      act(() => result.current.undo());
      act(() => result.current.edit(withLabel("b"), "label:x"));
      act(() => result.current.edit(withLabel("c"), "label:x"));
      act(() => result.current.undo());
      expect(result.current.definition).toEqual(base());
    });
  });

  it("an edit that changes nothing adds no step", () => {
    const { result } = open();
    act(() => result.current.edit((d) => d));
    expect(result.current.canUndo).toBe(false);
  });
});
