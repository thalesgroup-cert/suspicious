import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen, within } from "@testing-library/react";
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
    await userEvent.click(within(dialog).getByRole("button", { name: "Use this text" }));
    expect(within(dialog).getByLabelText(/^Rule text/)).toHaveValue("rule old { condition: true }");
  });

  it("deletes only after a confirmation", async () => {
    open();
    await userEvent.click(await screen.findByRole("button", { name: "Delete invoices" }));
    expect(deleteRule).not.toHaveBeenCalled();
    await userEvent.click(within(await screen.findByRole("dialog")).getByRole("button", { name: "Delete" }));
    expect(deleteRule).toHaveBeenCalledWith(3);
  });
});
