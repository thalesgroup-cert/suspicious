import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { renderWithProviders } from "@/test/utils";

vi.mock("@/features/settings/api", () => ({
  fetchAnalysisOptions: vi.fn(),
  saveAnalysisOption: vi.fn(),
  resetAnalysisOption: vi.fn(),
}));

import {
  fetchAnalysisOptions,
  resetAnalysisOption,
  saveAnalysisOption,
  type AnalysisOption,
} from "@/features/settings/api";
import { AnalysisOptionsPanel } from "@/features/settings/components/AnalysisOptionsPanel";

function option(over: Partial<AnalysisOption>): AnalysisOption {
  return {
    key: "url_analysis.max_per_domain", group: "URL analysis", label: "Links analyzed per domain", help: "Help.",
    kind: "int", choices: [], minimum: 1, maximum: 100, confirm: [], value: 5, default: 5, changed: false,
    last_change: null, ...over,
  };
}

const MAX = option({});
const TLDS = option({ key: "url_analysis.suspicious_tlds", label: "Suspicious domain endings", kind: "list", value: [], default: [] });
const RECHECK = option({
  key: "scoring.recheck_mode", group: "Re-checks", label: "Verdict re-checks", kind: "choice",
  choices: ["off", "log", "enforce"], confirm: ["enforce"], value: "off", default: "off",
});

const field = (name: string) => screen.findByRole("textbox", { name });
const button = (name: string) => screen.getByRole("button", { name });

async function type(name: string, text: string) {
  const input = await field(name);
  await userEvent.clear(input);
  await userEvent.type(input, text);
}

describe("AnalysisOptionsPanel", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(fetchAnalysisOptions).mockResolvedValue([MAX, TLDS, RECHECK]);
    vi.mocked(saveAnalysisOption).mockImplementation(async (key, value) =>
      option({ ...[MAX, TLDS, RECHECK].find((o) => o.key === key), value, changed: true }));
  });

  it("shows each group and saves one option", async () => {
    renderWithProviders(<AnalysisOptionsPanel />);
    expect(await screen.findByRole("heading", { name: "URL analysis" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Re-checks" })).toBeInTheDocument();
    expect(button("Save Links analyzed per domain")).toBeDisabled();
    await type("Links analyzed per domain", "3");
    await userEvent.click(button("Save Links analyzed per domain"));
    await waitFor(() => expect(saveAnalysisOption).toHaveBeenCalledWith("url_analysis.max_per_domain", 3));
    await waitFor(() => expect(button("Save Links analyzed per domain")).toBeDisabled());
  });

  it("offers reset only on a changed option", async () => {
    vi.mocked(fetchAnalysisOptions).mockResolvedValue([option({ value: 9, changed: true }), TLDS]);
    vi.mocked(resetAnalysisOption).mockResolvedValue(MAX);
    renderWithProviders(<AnalysisOptionsPanel />);
    expect(await field("Links analyzed per domain")).toHaveValue("9");
    expect(button("Reset Suspicious domain endings to default")).toBeDisabled();
    await userEvent.click(button("Reset Links analyzed per domain to default"));
    await waitFor(() => expect(resetAnalysisOption).toHaveBeenCalledWith("url_analysis.max_per_domain"));
    await waitFor(async () => expect(await field("Links analyzed per domain")).toHaveValue("5"));
  });

  it("asks before enforcing re-checks", async () => {
    renderWithProviders(<AnalysisOptionsPanel />);
    await userEvent.click(await screen.findByRole("combobox", { name: "Verdict re-checks" }));
    await userEvent.click(screen.getByRole("option", { name: "enforce" }));
    await userEvent.click(button("Save Verdict re-checks"));
    expect(screen.getByRole("dialog")).toHaveTextContent("closed cases");
    expect(saveAnalysisOption).not.toHaveBeenCalled();
    await userEvent.click(button("Save"));
    await waitFor(() => expect(saveAnalysisOption).toHaveBeenCalledWith("scoring.recheck_mode", "enforce"));
  });

  it("keeps the typed value and shows why a save failed", async () => {
    vi.mocked(saveAnalysisOption).mockRejectedValue({ response: { data: { error: "At most 100." } } });
    renderWithProviders(<AnalysisOptionsPanel />);
    await type("Links analyzed per domain", "500");
    await userEvent.click(button("Save Links analyzed per domain"));
    expect(await screen.findByText("At most 100.")).toBeInTheDocument();
    expect(await field("Links analyzed per domain")).toHaveValue("500");
  });

  it("keeps another option's draft after a save", async () => {
    renderWithProviders(<AnalysisOptionsPanel />);
    await type("Suspicious domain endings", "zip");
    await type("Links analyzed per domain", "3");
    await userEvent.click(button("Save Links analyzed per domain"));
    await waitFor(() => expect(button("Save Links analyzed per domain")).toBeDisabled());
    expect(await field("Suspicious domain endings")).toHaveValue("zip");
    expect(button("Save Suspicious domain endings")).toBeEnabled();
  });

  it("sends a list one entry per line", async () => {
    renderWithProviders(<AnalysisOptionsPanel />);
    await type("Suspicious domain endings", "zip{Enter}{Enter} mov ");
    await userEvent.click(button("Save Suspicious domain endings"));
    await waitFor(() => expect(saveAnalysisOption).toHaveBeenCalledWith("url_analysis.suspicious_tlds", ["zip", "mov"]));
  });

  it("says who changed an option, or that it was set outside this page", async () => {
    vi.mocked(fetchAnalysisOptions).mockResolvedValue([
      option({ changed: true, last_change: { user: "analyst-one", at: "2026-12-25T10:00:00Z", reset: false } }),
      { ...TLDS, changed: true },
    ]);
    renderWithProviders(<AnalysisOptionsPanel />);
    expect(await screen.findByText(/Changed by analyst-one/)).toBeInTheDocument();
    expect(screen.getByText("Set outside this page")).toBeInTheDocument();
  });

  it("says so when the options cannot be loaded", async () => {
    vi.mocked(fetchAnalysisOptions).mockRejectedValue(new Error("500"));
    renderWithProviders(<AnalysisOptionsPanel />);
    expect(await screen.findByRole("alert")).toHaveTextContent("Could not load the analysis options.");
  });

  it("locks the field while its save is running", async () => {
    vi.mocked(saveAnalysisOption).mockReturnValue(new Promise(() => {}));
    renderWithProviders(<AnalysisOptionsPanel />);
    await type("Suspicious domain endings", "zip");
    await userEvent.click(button("Save Suspicious domain endings"));
    await waitFor(async () => expect(await field("Suspicious domain endings")).toBeDisabled());
  });

  it("asks before a reset that turns enforcing back on", async () => {
    vi.mocked(fetchAnalysisOptions).mockResolvedValue([{ ...RECHECK, default: "enforce", changed: true }]);
    vi.mocked(resetAnalysisOption).mockResolvedValue({ ...RECHECK, value: "enforce", default: "enforce" });
    renderWithProviders(<AnalysisOptionsPanel />);
    await userEvent.click(await screen.findByRole("button", { name: "Reset Verdict re-checks to default" }));
    expect(screen.getByRole("dialog")).toHaveTextContent("closed cases");
    expect(resetAnalysisOption).not.toHaveBeenCalled();
    await userEvent.click(button("Reset"));
    await waitFor(() => expect(resetAnalysisOption).toHaveBeenCalledWith("scoring.recheck_mode"));
  });
});
