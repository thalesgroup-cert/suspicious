import { describe, expect, it } from "vitest";
import { failureTone, percent } from "../health";

describe("failureTone", () => {
  it("says nothing when there are too few jobs to judge", () => {
    expect(failureTone(4, 4)).toBe("none");
    expect(failureTone(0, 0)).toBe("none");
  });
  it("is ok below 10 percent", () => {
    expect(failureTone(50, 4)).toBe("ok");
  });
  it("warns from 10 percent and fails from 25 percent", () => {
    expect(failureTone(50, 5)).toBe("warning");
    expect(failureTone(20, 5)).toBe("error");
  });
  it("colours by the percentage it prints, so 24.5% reads 25% and is red", () => {
    expect(percent(200, 49)).toBe("25%");
    expect(failureTone(200, 49)).toBe("error");
  });
});
