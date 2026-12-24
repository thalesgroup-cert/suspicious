import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import { renderWithProviders, mockMe } from "@/test/utils";

vi.mock("@/api/auth", () => ({ getMe: vi.fn() }));
vi.mock("@/api/client", () => ({ api: { get: vi.fn() } }));

import { getMe } from "@/api/auth";
import { api } from "@/api/client";
import { NoEngineNotice } from "../NoEngineNotice";

const TEXT = /No analysis engine is enabled, so submissions are not analyzed/;
const get = vi.mocked(api.get);

const answer = (analysis_engine: boolean) => get.mockResolvedValue({ data: { enabled: [], analysis_engine } } as never);
const as = (permissions: string[]) => vi.mocked(getMe).mockResolvedValue({ ...mockMe, permissions } as never);

describe("NoEngineNotice", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    as(["manage_settings"]);
  });

  it("warns someone who can manage settings and links to the connectors", async () => {
    answer(false);
    renderWithProviders(<NoEngineNotice />);
    expect(await screen.findByText(TEXT)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Connectors" })).toHaveAttribute("href", "/settings/connectors");
  });

  it("says nothing when an engine is enabled", async () => {
    answer(true);
    renderWithProviders(<NoEngineNotice />);
    await waitFor(() => expect(get).toHaveBeenCalled());
    expect(screen.queryByText(TEXT)).not.toBeInTheDocument();
  });

  it("asks nothing and says nothing to someone who cannot manage settings", async () => {
    as([]);
    answer(false);
    renderWithProviders(<NoEngineNotice />);
    await waitFor(() => expect(getMe).toHaveBeenCalled());
    expect(screen.queryByText(TEXT)).not.toBeInTheDocument();
    expect(get).not.toHaveBeenCalled();
  });
});
