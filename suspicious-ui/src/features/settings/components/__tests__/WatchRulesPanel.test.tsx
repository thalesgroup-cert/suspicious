import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { renderWithProviders } from "@/test/utils";

vi.mock("@/features/settings/api", () => ({
  WATCH_FIELDS: ["subject", "body", "sender", "url", "attachment"],
  listWatchRules: vi.fn(),
  createWatchRule: vi.fn(),
  updateWatchRule: vi.fn(),
  deleteWatchRule: vi.fn(),
}));

import { createWatchRule, deleteWatchRule, listWatchRules, updateWatchRule } from "@/features/settings/api";
import { WatchRulesPanel } from "@/features/settings/components/WatchRulesPanel";

const rule = { id: 1, name: "Falcon", pattern: "falcon", is_regex: false, fields: ["body"], enabled: true, added_by: "a", created_at: "2026-11-30T10:00:00Z" } as never;

describe("WatchRulesPanel", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(listWatchRules).mockResolvedValue([rule]);
  });

  it("lists rules with their fields and shows regexes between slashes", async () => {
    vi.mocked(listWatchRules).mockResolvedValue([rule, { ...(rule as object), id: 2, name: "Inv", pattern: "INV-\\d+", is_regex: true, fields: [] } as never]);
    renderWithProviders(<WatchRulesPanel />);
    expect(await screen.findByText("Falcon")).toBeInTheDocument();
    expect(screen.getAllByRole("listitem")[0]).toHaveTextContent("body");
    expect(screen.getByText("/INV-\\d+/")).toBeInTheDocument();
    expect(screen.getByText("everywhere")).toBeInTheDocument();
  });

  it("adds a rule with the chosen fields, then clears the form", async () => {
    const user = userEvent.setup();
    vi.mocked(createWatchRule).mockResolvedValue(rule);
    renderWithProviders(<WatchRulesPanel />);
    await screen.findByText("Falcon");
    const add = screen.getByRole("button", { name: "Add rule" });
    expect(add).toBeDisabled();
    await user.type(screen.getByLabelText("Name"), "Wire");
    await user.type(screen.getByLabelText("Pattern"), "wire transfer");
    await user.click(screen.getByRole("button", { name: "subject" }));
    await user.click(add);
    await waitFor(() => expect(createWatchRule).toHaveBeenCalledWith({ name: "Wire", pattern: "wire transfer", is_regex: false, fields: ["subject"] }));
    await waitFor(() => expect(screen.getByLabelText("Name")).toHaveValue(""));
  });

  it("shows the server's reason when a rule is refused", async () => {
    const user = userEvent.setup();
    vi.mocked(createWatchRule).mockRejectedValue({ response: { data: { pattern: "This pattern nests a repeat inside a repeat, which can hang the matcher. Rewrite it." } } });
    renderWithProviders(<WatchRulesPanel />);
    await screen.findByText("Falcon");
    await user.type(screen.getByLabelText("Name"), "Bad");
    await user.type(screen.getByLabelText("Pattern"), "x");
    await user.click(screen.getByRole("button", { name: "Add rule" }));
    expect(await screen.findByText(/nests a repeat/)).toBeInTheDocument();
  });

  it("switches a rule off and deletes it", async () => {
    const user = userEvent.setup();
    vi.mocked(updateWatchRule).mockResolvedValue(rule);
    vi.mocked(deleteWatchRule).mockResolvedValue();
    renderWithProviders(<WatchRulesPanel />);
    await user.click(await screen.findByRole("switch", { name: "Enable Falcon" }));
    await waitFor(() => expect(updateWatchRule).toHaveBeenCalledWith(1, { enabled: false }));
    await user.click(screen.getByRole("button", { name: "Delete Falcon" }));
    await waitFor(() => expect(deleteWatchRule).toHaveBeenCalled());
  });
});
