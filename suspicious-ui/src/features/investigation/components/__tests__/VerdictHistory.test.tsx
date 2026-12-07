import { describe, it, expect } from "vitest";
import { screen } from "@testing-library/react";
import { renderWithProviders } from "@/test/utils";
import VerdictHistory from "../VerdictHistory";

describe("VerdictHistory", () => {
  it("lists each verdict with its reason, and what it was before when it changed", () => {
    renderWithProviders(
      <VerdictHistory
        entries={[
          { at: "2026-12-06T21:00:00Z", reason: "initial", classification: "SAFE", score: 1, confidence: 0.9, previous: null },
          { at: "2026-12-06T22:14:17Z", reason: "recheck", classification: "DANGEROUS", score: 9, confidence: 0.9, previous: "SAFE" },
        ]}
      />,
    );
    expect(screen.getByText("Verdict history")).toBeInTheDocument();
    const rows = screen.getAllByRole("listitem");
    expect(rows).toHaveLength(2);
    expect(rows[0]).toHaveTextContent("Safe");
    expect(rows[0]).toHaveTextContent("First analysis");
    expect(rows[1]).toHaveTextContent("Dangerous (was Safe)");
    expect(rows[1]).toHaveTextContent("Analysed again");
  });

  it("names the AI recovery as the AI analysis completing", () => {
    renderWithProviders(
      <VerdictHistory
        entries={[{ at: "2026-12-06T22:00:00Z", reason: "recovery", classification: "SAFE", score: 1, confidence: 0.9, previous: "INCONCLUSIVE" }]}
      />,
    );
    const row = screen.getByRole("listitem");
    expect(row).toHaveTextContent("Safe (was Inconclusive)");
    expect(row).toHaveTextContent("AI analysis completed");
  });

  it("shows a reason it does not know as it is, and a date it cannot read as it is", () => {
    renderWithProviders(
      <VerdictHistory entries={[{ at: "not a date", reason: "other", classification: "", score: null, confidence: null, previous: null }]} />,
    );
    const row = screen.getByRole("listitem");
    expect(row).toHaveTextContent("Unknown");
    expect(row).toHaveTextContent("other");
    expect(row).toHaveTextContent("not a date");
  });
});
