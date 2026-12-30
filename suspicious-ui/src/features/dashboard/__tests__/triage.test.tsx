import { describe, it, expect } from "vitest";
import { screen, within } from "@testing-library/react";
import { renderWithProviders } from "@/test/utils";
import { fixtureDashboardSummary } from "@/test/fixtures";
import TriagePanel from "../components/TriagePanel";
import { duration, share } from "../format";

const summary = fixtureDashboardSummary;

describe("duration", () => {
  it("reads as people say it", () => {
    expect(duration(null)).toBe("-");
    expect(duration(0)).toBe("0 s");
    expect(duration(45)).toBe("45 s");
    expect(duration(60)).toBe("1 min");
    expect(duration(719)).toBe("12 min");
    expect(duration(3600)).toBe("1 h");
    expect(duration(12000)).toBe("3 h 20 min");
    expect(duration(86400)).toBe("1 d");
    expect(duration(2 * 86400 + 4 * 3600)).toBe("2 d 4 h");
  });
});

describe("share", () => {
  it("is a whole percent, <1% for a small share, and a dash without a base", () => {
    expect(share(400, 491)).toBe("81%");
    expect(share(1, 1000)).toBe("<1%");
    expect(share(0, 100)).toBe("0%");
    expect(share(0, 0)).toBe("-");
  });
});

describe("TriagePanel", () => {
  it("shows the medians, the spread and last month's median", () => {
    renderWithProviders(<TriagePanel summary={summary} />);
    const verdict = screen.getByRole("region", { name: "Time to verdict" });
    expect(within(verdict).getByText("9 min")).toBeInTheDocument();
    expect(within(verdict).getByText("9 in 10 within 1 h 30 min")).toBeInTheDocument();
    expect(within(verdict).getByText("vs September: 13 min")).toBeInTheDocument();
  });

  it("shows the hands-free and challenged shares and the campaigns", () => {
    renderWithProviders(<TriagePanel summary={summary} />);
    expect(within(screen.getByRole("region", { name: "Handled without an analyst" })).getByText("81%")).toBeInTheDocument();
    expect(within(screen.getByRole("region", { name: "Challenged by reporters" })).getByText("2%")).toBeInTheDocument();
    const campaigns = screen.getByRole("region", { name: "Campaigns" });
    expect(within(campaigns).getByText("9")).toBeInTheDocument();
    expect(within(campaigns).getByText("120 reports, the largest has 31")).toBeInTheDocument();
  });

  it("says so when nothing could be measured, with no comparison to a month without data", () => {
    const empty = {
      ...summary,
      triage: { ...summary.triage, time_to_verdict: { median: null, p90: null, n: 0 }, time_to_report: { median: null, p90: null, n: 0 }, finished: 0, campaigns: { count: 0, largest: 0, cases: 0 } },
    };
    renderWithProviders(<TriagePanel summary={empty} />);
    const verdict = screen.getByRole("region", { name: "Time to verdict" });
    expect(within(verdict).getByText("No finished case yet")).toBeInTheDocument();
    expect(within(verdict).queryByText(/vs September/)).toBeNull();
    expect(within(screen.getByRole("region", { name: "Handled without an analyst" })).getByText("-")).toBeInTheDocument();
    expect(screen.getByText("None among this month's cases")).toBeInTheDocument();
  });
});
