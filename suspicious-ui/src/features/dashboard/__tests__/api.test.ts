import { describe, it, expect, vi, beforeEach } from "vitest";
import { api } from "@/api/client";
import { getDashboardScopes, getDashboardSummary } from "../api";

vi.mock("@/api/client", () => ({ api: { get: vi.fn() } }));

describe("dashboard api", () => {
  beforeEach(() => vi.mocked(api.get).mockReset());

  it("requests the summary with month, year and scope", async () => {
    vi.mocked(api.get).mockResolvedValue({ data: {} });
    await getDashboardSummary({ month: 10, year: 2026, scope: "COUNTRY:AU" });
    expect(api.get).toHaveBeenCalledWith("/dashboard/summary/", {
      params: { month: 10, year: 2026, scope: "COUNTRY:AU" },
    });
  });

  it("reads the triage block, keeping a missing duration null and dropping non-numbers", async () => {
    vi.mocked(api.get).mockResolvedValue({
      data: {
        triage: {
          time_to_verdict: { median: 90, p90: "x", n: 4 },
          time_to_report: null,
          finished: 10,
          handled_without_analyst: 7,
          challenged: 1,
          campaigns: { count: 2, largest: 5, cases: 6 },
        },
      },
    });
    const s = await getDashboardSummary({ month: 10, year: 2026 });
    expect(s.triage.time_to_verdict).toEqual({ median: 90, p90: null, n: 4 });
    expect(s.triage.time_to_report).toEqual({ median: null, p90: null, n: 0 });
    expect(s.triage.campaigns).toEqual({ count: 2, largest: 5, cases: 6 });
  });

  it("normalises a sparse summary: numbers default to 0, top_reporters stays null", async () => {
    vi.mocked(api.get).mockResolvedValue({
      data: {
        month: 10,
        year: 2026,
        scope: { key: "OWN_COUNTRY", label: "My country (AU)" },
        reports: 12,
        outcomes: { safe: 3 },
        trend: [{ week_start: "2026-09-28", reports: 2 }, { week_start: 5 }],
        top_reporters: null,
      },
    });
    const s = await getDashboardSummary({ month: 10, year: 2026 });
    expect(s.scope).toEqual({ key: "OWN_COUNTRY", label: "My country (AU)" });
    expect(s.reports).toBe(12);
    expect(s.outcomes).toEqual({ safe: 3, inconclusive: 0, suspicious: 0, dangerous: 0, failure: 0 });
    expect(s.in_progress).toBe(0);
    expect(s.by_type).toEqual({ MAIL: 0, FILE: 0, URL: 0, IP: 0, HASH: 0, IOC: 0, UNKNOWN: 0 });
    const none = {
      time_to_verdict: { median: null, p90: null, n: 0 },
      time_to_report: { median: null, p90: null, n: 0 },
      finished: 0,
      handled_without_analyst: 0,
      challenged: 0,
      campaigns: { count: 0, largest: 0, cases: 0 },
    };
    expect(s.triage).toEqual(none);
    expect(s.previous).toEqual({
      reports: 0,
      outcomes: { safe: 0, inconclusive: 0, suspicious: 0, dangerous: 0, failure: 0 },
      triage: none,
    });
    expect(s.trend).toEqual([{ week_start: "2026-09-28", reports: 2 }]);
    expect(s.top_reporters).toBeNull();
  });

  it("keeps top_reporters for elevated payloads", async () => {
    vi.mocked(api.get).mockResolvedValue({
      data: { top_reporters: [{ label: "elena.voss", value: 4 }, { label: "", value: 1 }] },
    });
    const s = await getDashboardSummary({ month: 10, year: 2026 });
    expect(s.top_reporters).toEqual([{ label: "elena.voss", value: 4 }]);
    expect(s.scope).toEqual({ key: "ALL", label: "Overall" });
  });

  it("normalises the scopes list and falls back to Overall", async () => {
    vi.mocked(api.get).mockResolvedValue({
      data: { default: "OWN_COUNTRY", options: [{ key: "OWN_COUNTRY", label: "My country (AU)" }, { key: "ALL", label: "Overall" }, { nope: 1 }] },
    });
    expect(await getDashboardScopes()).toEqual({
      default: "OWN_COUNTRY",
      options: [{ key: "OWN_COUNTRY", label: "My country (AU)" }, { key: "ALL", label: "Overall" }],
    });
    expect(api.get).toHaveBeenCalledWith("/dashboard/scopes/");

    vi.mocked(api.get).mockResolvedValue({ data: {} });
    expect(await getDashboardScopes()).toEqual({ default: "ALL", options: [{ key: "ALL", label: "Overall" }] });
  });
});
