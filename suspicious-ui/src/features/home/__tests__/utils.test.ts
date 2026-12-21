import { describe, it, expect } from "vitest";
import { DANGER_ORDER, short, sum } from "@/features/home/utils";

describe("short", () => {
  it("trims and returns within the limit", () => {
    expect(short("  hi  ")).toBe("hi");
    expect(short("abc", 5)).toBe("abc");
  });

  it("truncates past the limit and tolerates undefined", () => {
    expect(short("abcdef", 4)).toBe("abc…");
    expect(short(undefined)).toBe("");
  });
});

describe("sum", () => {
  it("adds the values, empty sums to 0", () => {
    expect(sum([1, 2, 3])).toBe(6);
    expect(sum([])).toBe(0);
  });
});

describe("danger order", () => {
  it("orders the labels from safest to worst", () => {
    expect(DANGER_ORDER).toEqual(["Safe", "Inconclusive", "Suspicious", "Dangerous"]);
  });
});
