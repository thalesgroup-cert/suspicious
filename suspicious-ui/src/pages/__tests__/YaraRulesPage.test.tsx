import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import userEvent from "@testing-library/user-event";
import { Route, Routes } from "react-router";
import { renderWithProviders, mockMe } from "@/test/utils";
import { permissionsFor } from "@/test/permissions";

vi.mock("@/api/auth", () => ({
  getMe: vi.fn(),
  login: vi.fn(),
  logout: vi.fn(),
  hydrateColorsAfterSso: vi.fn(),
  hydrateAppearanceFromMe: vi.fn(),
}));

vi.mock("@/features/yara/api", () => ({
  listRules: vi.fn(), getRule: vi.fn(), createRule: vi.fn(), updateRule: vi.fn(), deleteRule: vi.fn(), tryRule: vi.fn(),
}));

import { getMe } from "@/api/auth";
import { createRule, deleteRule, getRule, listRules, tryRule, updateRule } from "@/features/yara/api";
import ProtectedRoute from "@/app/ProtectedRoute";
import YaraRulesPage from "../YaraRulesPage";

const RULE = { id: 3, name: "invoices", enabled: true, revision: 2, updated_by: "ana", updated_at: "2026-12-25T08:00:00Z" };
const TEXT = 'rule a { condition: true }';
const DETAIL = {
  ...RULE, text: TEXT,
  history: [{ action: "changed", by: "ana", at: "2026-12-25T08:00:00Z", name: "invoices", text: "rule old { condition: true }", enabled: true }],
};
const refused = (status: number, data: object) => Object.assign(new Error("x"), { response: { status, data } });

const app = (
  <Routes>
    <Route path="/" element={<div>home page</div>} />
    <Route path="/workflows/yara" element={<ProtectedRoute requirePerm="manage_workflows"><YaraRulesPage /></ProtectedRoute>} />
  </Routes>
);
const open = () => renderWithProviders(app, { initialPath: "/workflows/yara" });

describe("YaraRulesPage", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(getMe).mockResolvedValue({ ...mockMe, groups: ["CERT"], permissions: permissionsFor(["CERT"]) } as never);
    vi.mocked(listRules).mockResolvedValue({ rules: [RULE], max_rules: 200, max_text: 20480 });
    vi.mocked(getRule).mockResolvedValue(DETAIL);
    vi.mocked(updateRule).mockResolvedValue(DETAIL);
    vi.mocked(createRule).mockResolvedValue(DETAIL);
    vi.mocked(deleteRule).mockResolvedValue(undefined);
  });

  it("sends someone without manage_workflows home", async () => {
    vi.mocked(getMe).mockResolvedValue({ ...mockMe, groups: ["CISO"], permissions: permissionsFor(["CISO"]) } as never);
    open();
    expect(await screen.findByText("home page")).toBeInTheDocument();
  });

  it("turns a rule off with the revision it was read at", async () => {
    open();
    await userEvent.click(await screen.findByRole("switch", { name: "Rule invoices is on" }));
    expect(updateRule).toHaveBeenCalledWith(3, { revision: 2, enabled: false });
  });

  it("shows why a new rule is refused and keeps what was typed", async () => {
    vi.mocked(createRule).mockRejectedValueOnce(refused(400, { detail: "The rule does not compile: line 1: oops" }));
    open();
    await userEvent.click(await screen.findByRole("button", { name: "New rule" }));
    const dialog = await screen.findByRole("dialog");
    await userEvent.type(within(dialog).getByLabelText(/^Name/), "mine");
    await userEvent.click(within(dialog).getByRole("button", { name: "Save" }));
    expect(await within(dialog).findByText(/does not compile: line 1/)).toBeInTheDocument();
    expect(within(dialog).getByLabelText(/^Name/)).toHaveValue("mine");
  });

  it("tries the text in the editor on a case and loads an earlier text", async () => {
    vi.mocked(tryRule).mockResolvedValue({
      matched: true, results: [{ item: "text body", status: "done", detail: "draft/a", matches: 1 }],
    });
    open();
    await userEvent.click(await screen.findByRole("button", { name: "Edit invoices" }));
    const dialog = await screen.findByRole("dialog");
    await userEvent.type(await within(dialog).findByLabelText("Investigation number"), "12");
    await userEvent.click(within(dialog).getByRole("button", { name: "Try" }));
    expect(tryRule).toHaveBeenCalledWith(TEXT, 12);
    expect(await within(dialog).findByText("text body: draft/a")).toBeInTheDocument();
    await userEvent.click(within(dialog).getByRole("button", { name: /^Use the text of/ }));
    expect(within(dialog).getByLabelText(/^Rule text/)).toHaveValue("rule old { condition: true }");
  });

  it("opens a rule from the server each time, never from what it held before", async () => {
    const client = new QueryClient({ defaultOptions: { queries: { staleTime: 30_000, gcTime: 300_000, retry: false } } });
    renderWithProviders(<QueryClientProvider client={client}>{app}</QueryClientProvider>, { initialPath: "/workflows/yara" });
    await userEvent.click(await screen.findByRole("button", { name: "Edit invoices" }));
    await within(await screen.findByRole("dialog")).findByLabelText(/^Rule text/);
    await userEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    vi.mocked(getRule).mockResolvedValue({ ...DETAIL, enabled: false, revision: 3, text: "rule newer { condition: true }" });
    await userEvent.click(screen.getByRole("button", { name: "Edit invoices" }));
    const dialog = await screen.findByRole("dialog");
    expect(await within(dialog).findByLabelText(/^Rule text/)).toHaveValue("rule newer { condition: true }");
    await userEvent.click(within(dialog).getByRole("button", { name: "Save" }));
    expect(updateRule).toHaveBeenCalledWith(3, { revision: 3, name: "invoices", text: "rule newer { condition: true }", enabled: false });
  });

  it("asks before dropping typed text, and undoes a loaded earlier text", async () => {
    open();
    await userEvent.click(await screen.findByRole("button", { name: "Edit invoices" }));
    const dialog = await screen.findByRole("dialog");
    const text = await within(dialog).findByLabelText(/^Rule text/);
    await userEvent.type(text, " ");
    await userEvent.keyboard("{Escape}");
    expect(within(dialog).getByText("Discard your changes?")).toBeInTheDocument();
    await userEvent.click(within(dialog).getByRole("button", { name: "Keep editing" }));
    await userEvent.click(within(dialog).getByRole("button", { name: /^Use the text of/ }));
    await userEvent.type(text, "x"); // typing on the loaded text keeps the draft it replaced
    await userEvent.click(within(dialog).getByRole("button", { name: "Undo" }));
    expect(text).toHaveValue(`${TEXT} `);
  });

  it("drops the result of a try when the text changes", async () => {
    vi.mocked(tryRule).mockResolvedValue({ matched: true, results: [] });
    open();
    await userEvent.click(await screen.findByRole("button", { name: "Edit invoices" }));
    const dialog = await screen.findByRole("dialog");
    await userEvent.type(await within(dialog).findByLabelText("Investigation number"), "12");
    await userEvent.click(within(dialog).getByRole("button", { name: "Try" }));
    await within(dialog).findByText("The text in the editor matches.");
    await userEvent.type(within(dialog).getByLabelText(/^Rule text/), " ");
    await waitFor(() => expect(within(dialog).queryByText("The text in the editor matches.")).not.toBeInTheDocument());
  });

  it("deletes only after a confirmation", async () => {
    open();
    await userEvent.click(await screen.findByRole("button", { name: "Delete invoices" }));
    expect(deleteRule).not.toHaveBeenCalled();
    await userEvent.click(within(await screen.findByRole("dialog")).getByRole("button", { name: "Delete" }));
    expect(deleteRule).toHaveBeenCalledWith(3);
  });
});
