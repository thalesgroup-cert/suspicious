import { describe, it, expect } from "vitest";
import { adviceFor } from "../advice";

const NOT_FINISHED = /not finished/i;

describe("adviceFor", () => {
  it.each(["NEW", "IN_PROGRESS"])("a %s case is not finished, whatever its placeholder verdict", (status) => {
    expect(adviceFor("INCONCLUSIVE", status)).toMatch(NOT_FINISHED);
    expect(adviceFor("SAFE", status)).toMatch(NOT_FINISHED);
  });

  it.each([
    ["DANGEROUS", /do not click/i],
    ["SUSPICIOUS", /do not click/i],
    ["SAFE", /no threat/i],
    ["ALLOW_LISTED", /no threat/i],
    ["INCONCLUSIVE", /could not decide/i],
    ["FAILURE", /could not be analyzed/i],
  ])("a finished %s case gets its own advice", (result, text) => {
    const advice = adviceFor(result, "DONE");
    expect(advice).toMatch(text);
    expect(advice).not.toMatch(NOT_FINISHED);
  });
});
