import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes } from "react-router";
import { page } from "vitest/browser";
import { renderWithProviders, mockMe } from "@/test/utils";

vi.mock("@/api/auth", () => ({
  getMe: vi.fn(),
  login: vi.fn(),
  logout: vi.fn(),
  hydrateColorsAfterSso: vi.fn(),
  hydrateAppearanceFromMe: vi.fn(),
}));
vi.mock("@/features/workflows/api", async (original) => ({
  ...(await original<typeof import("@/features/workflows/api")>()),
  getWorkflow: vi.fn(),
  getBlocks: vi.fn(),
  listWorkflows: vi.fn(),
}));

import { getMe } from "@/api/auth";
import * as api from "@/features/workflows/api";
import type { Definition } from "@/features/workflows/model";
import WorkflowEditorPage from "../WorkflowEditorPage";

const ids = Array.from({ length: 40 }, (_, i) => `c${i}`);
const long: Definition = {
  blocks: {
    start: { type: "start" },
    ...Object.fromEntries(ids.map((id, i) => [id, { type: "check" as const, check: "base.lists", label: `Step ${i}` }])),
    end: { type: "end" },
  },
  links: [
    { from: "start", way: "next", to: ids[0] },
    ...ids.map((id, i) => ({ from: id, way: "done", to: ids[i + 1] ?? "end" })),
  ],
};

describe("WorkflowEditorPage, a long step list", () => {
  beforeEach(async () => {
    await page.viewport(1280, 700);
    vi.mocked(getMe).mockResolvedValue(mockMe as never);
    vi.mocked(api.getBlocks).mockResolvedValue({
      checks: [{ key: "base.lists", label: "Lists", layer: "base", outputs: {} }],
      operators: [], overs: [], joins: [], check_ways: ["done", "no_data", "failed"], max_blocks: 60,
    } as never);
    vi.mocked(api.getWorkflow).mockResolvedValue({
      id: 5, name: "Mine", subject: "mail", shipped: false, running: false, number: null, published_by: null,
      published_at: null, revision: 1, draft: long, draft_by: null, draft_at: null, problems: [], versions: [],
    } as never);
    vi.mocked(api.listWorkflows).mockResolvedValue({ mode: "compare", workflows: [] } as never);
  });
  afterEach(async () => { window.scrollTo(0, 0); await page.viewport(414, 896); });

  it("keeps the step settings on screen while the last step is reached", async () => {
    renderWithProviders(
      <Routes><Route path="/workflows/:id" element={<WorkflowEditorPage />} /></Routes>,
      { initialPath: "/workflows/5", routePath: "*" },
    );
    const list = await screen.findByRole("list", { name: "Steps" });
    await userEvent.click(screen.getByRole("button", { name: /Step 39/ }));
    const settings = screen.getByRole("region", { name: "Step settings" });
    const top = settings.getBoundingClientRect().top;
    expect(top).toBeGreaterThanOrEqual(0);
    expect(top).toBeLessThan(window.innerHeight);
    // the list scrolls inside its own column, not the whole page
    const column = list.parentElement!;
    expect(column.scrollHeight).toBeGreaterThan(column.clientHeight);
    expect(column.clientHeight).toBeLessThanOrEqual(window.innerHeight);
  });
});
