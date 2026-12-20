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
  testWatchRule: vi.fn(),
}));

import { createWatchRule, deleteWatchRule, listWatchRules, testWatchRule, updateWatchRule } from "@/features/settings/api";
import { WatchRulesPanel } from "@/features/settings/components/WatchRulesPanel";

const rule = { id: 1, name: "Falcon", pattern: "falcon", is_regex: false, fields: ["body"], enabled: true, added_by: "a", created_at: "2026-11-30T10:00:00Z", conditions: {}, hit_count: 0, last_hit: null } as never;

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

  it("adds a rule with several conditions", async () => {
    const user = userEvent.setup();
    vi.mocked(createWatchRule).mockResolvedValue(rule);
    renderWithProviders(<WatchRulesPanel />);
    await screen.findByText("Falcon");
    await user.type(screen.getByLabelText("Name"), "Wire");
    await user.type(screen.getByLabelText("Pattern"), "invoice");
    await user.click(screen.getByRole("button", { name: "Add condition" }));
    expect(screen.getByRole("button", { name: "Add rule" })).toBeDisabled(); // the new condition is empty
    await user.type(screen.getByLabelText("Condition 2 pattern"), "wire");
    await user.click(screen.getByRole("button", { name: "Condition 2 body" }));
    await user.click(screen.getByRole("button", { name: "any condition" }));
    await user.click(screen.getByRole("button", { name: "Add rule" }));
    await waitFor(() => expect(createWatchRule).toHaveBeenCalledWith({
      name: "Wire", pattern: "invoice", is_regex: false, fields: [],
      conditions: { join: "any", more: [{ pattern: "wire", is_regex: false, fields: ["body"] }] },
    }));
    await waitFor(() => expect(screen.queryByLabelText("Condition 2 pattern")).not.toBeInTheDocument());
  });

  it("removes a condition again", async () => {
    const user = userEvent.setup();
    renderWithProviders(<WatchRulesPanel />);
    await screen.findByText("Falcon");
    await user.click(screen.getByRole("button", { name: "Add condition" }));
    await user.click(screen.getByRole("button", { name: "Remove condition 2" }));
    expect(screen.queryByLabelText("Condition 2 pattern")).not.toBeInTheDocument();
  });

  it("tries the rule being written on a past case", async () => {
    const user = userEvent.setup();
    vi.mocked(testWatchRule).mockResolvedValueOnce({ matched: true, field: "body", excerpt: "about falcon" })
      .mockResolvedValueOnce({ matched: false, field: null, excerpt: null });
    renderWithProviders(<WatchRulesPanel />);
    await screen.findByText("Falcon");
    const run = screen.getByRole("button", { name: "Test on case" });
    expect(run).toBeDisabled();
    await user.type(screen.getByLabelText("Pattern"), "falcon");
    await user.type(screen.getByLabelText("Case number"), "12");
    await user.click(run);
    expect(await screen.findByText(/Matches in body: about falcon/)).toBeInTheDocument();
    expect(testWatchRule).toHaveBeenCalledWith({ pattern: "falcon", is_regex: false, fields: [], case_id: 12 });
    await user.type(screen.getByLabelText("Pattern"), "x"); // an edited rule drops the old answer
    expect(screen.queryByText(/Matches in body/)).not.toBeInTheDocument();
    await user.click(run);
    expect(await screen.findByText("Does not match case 12.")).toBeInTheDocument();
  });

  it("shows a rule's conditions and how often it hit", async () => {
    vi.mocked(listWatchRules).mockResolvedValue([{
      ...(rule as object), hit_count: 3, last_hit: "2026-12-01T10:00:00Z",
      conditions: { join: "all", more: [{ pattern: "wire", is_regex: false, fields: [] }] },
    } as never]);
    renderWithProviders(<WatchRulesPanel />);
    const row = (await screen.findAllByRole("listitem"))[0];
    expect(row).toHaveTextContent(/and.*wire/);
    expect(row).toHaveTextContent(/3 hits, last/);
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
    await user.type(screen.getByLabelText("Pattern"), "y"); // the refusal was about the rule as it was
    expect(screen.queryByText(/nests a repeat/)).not.toBeInTheDocument();
  });

  it("switches a rule off and deletes it", async () => {
    const user = userEvent.setup();
    vi.mocked(updateWatchRule).mockResolvedValue(rule);
    vi.mocked(deleteWatchRule).mockResolvedValue();
    renderWithProviders(<WatchRulesPanel />);
    await user.click(await screen.findByRole("switch", { name: "Enable Falcon" }));
    await waitFor(() => expect(updateWatchRule).toHaveBeenCalledWith(1, { enabled: false }));
    await user.click(screen.getByRole("button", { name: "Delete Falcon" }));
    const dialog = await screen.findByRole("dialog", { name: "Delete rule" });
    expect(dialog).toHaveTextContent("Falcon");
    expect(deleteWatchRule).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: "Delete rule" }));
    await waitFor(() => expect(deleteWatchRule).toHaveBeenCalled());
  });

  it("keeps the rule's name in the dialog while it closes", async () => {
    const user = userEvent.setup();
    renderWithProviders(<WatchRulesPanel />);
    await user.click(await screen.findByRole("button", { name: "Delete Falcon" }));
    const dialog = await screen.findByRole("dialog", { name: "Delete rule" });
    await user.click(screen.getByRole("button", { name: "Cancel" }));
    expect(dialog).toHaveTextContent("Falcon");
    expect(deleteWatchRule).not.toHaveBeenCalled();
  });
});
