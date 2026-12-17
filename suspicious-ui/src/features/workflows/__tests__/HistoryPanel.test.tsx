import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { renderWithProviders } from "@/test/utils";

vi.mock("@/features/workflows/api", async (original) => ({
  ...(await original<typeof import("@/features/workflows/api")>()),
  getVersion: vi.fn(),
}));

import * as api from "@/features/workflows/api";
import HistoryPanel from "../components/HistoryPanel";
import type { Definition } from "../model";

const v1: Definition = {
  blocks: { start: { type: "start" }, a: { type: "check", check: "base.lists" }, end: { type: "end" } },
  links: [{ from: "start", way: "next", to: "a" }, { from: "a", way: "done", to: "end" }],
};
const v2: Definition = structuredClone(v1);
(v2.blocks.a as { required?: boolean }).required = true;
v2.blocks.b = { type: "check", check: "base.headers", label: "Headers" };

const versions = [
  { number: 2, note: "second try", published_by: "ann", published_at: "2026-12-17T10:00:00Z" },
  { number: 1, note: "first", published_by: "bob", published_at: "2026-12-16T10:00:00Z" },
];

describe("HistoryPanel", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(api.getVersion).mockImplementation(async (_id, number) => ({
      ...versions.find((v) => v.number === number)!,
      definition: number === 2 ? v2 : v1,
    }));
  });

  it("compares the current version with the previous one", async () => {
    renderWithProviders(<HistoryPanel id={5} versions={versions} currentNumber={2} onLoad={vi.fn()} />);
    expect(await screen.findByText("Headers")).toBeInTheDocument();
    expect(screen.getByText("a: required")).toBeInTheDocument();
    expect(screen.getByLabelText("Compare")).toHaveValue("2");
    expect(screen.getByLabelText("with")).toHaveValue("1");
    expect(api.getVersion).toHaveBeenCalledWith(5, 1);
    expect(api.getVersion).toHaveBeenCalledWith(5, 2);
  });

  it("says so when two versions are the same", async () => {
    renderWithProviders(<HistoryPanel id={5} versions={versions} currentNumber={2} onLoad={vi.fn()} />);
    await screen.findByText("Headers");
    await userEvent.selectOptions(screen.getByLabelText("with"), "2");
    expect(await screen.findByText("No differences")).toBeInTheDocument();
  });

  it("hands the chosen version's definition to onLoad", async () => {
    const onLoad = vi.fn();
    renderWithProviders(<HistoryPanel id={5} versions={versions} currentNumber={2} onLoad={onLoad} />);
    await userEvent.click(await screen.findByRole("button", { name: "Load version 1 into draft" }));
    await waitFor(() => expect(onLoad).toHaveBeenCalledWith(v1));
  });

  it("lists two steps with the same label without a duplicate key", async () => {
    const twin: Definition = structuredClone(v1);
    twin.blocks.b = { type: "check", check: "base.headers", label: "Same" };
    twin.blocks.c = { type: "check", check: "base.headers", label: "Same" };
    vi.mocked(api.getVersion).mockImplementation(async (_id, number) => ({
      ...versions.find((v) => v.number === number)!, definition: number === 2 ? twin : v1,
    }));
    const spy = vi.spyOn(console, "error").mockImplementation(() => undefined);
    renderWithProviders(<HistoryPanel id={5} versions={versions} currentNumber={2} onLoad={vi.fn()} />);
    expect(await screen.findAllByText("Same")).toHaveLength(2);
    expect(spy.mock.calls.flat().join(" ")).not.toMatch(/same key/);
    spy.mockRestore();
  });
});
