import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { screen } from "@testing-library/react";
import { renderWithProviders } from "@/test/utils";
import { stubMatchMedia } from "@/test/matchMedia";
import { fixtureMe } from "@/test/fixtures";

vi.mock("@/api/auth", () => ({ getMe: vi.fn(), hydrateColorsAfterSso: vi.fn(), hydrateAppearanceFromMe: vi.fn() }));
vi.mock("@/features/campaigns/api", () => ({ getCampaignDetail: vi.fn() }));

import { getMe } from "@/api/auth";
import { getCampaignDetail, type CampaignDetail } from "@/features/campaigns/api";
import CampaignDetailPage from "../CampaignDetailPage";

const detail: CampaignDetail = {
  ref: "261224-abcde",
  title: "Invoice overdue",
  members_total: 3,
  dangerous: 1,
  first_joined: "2026-12-22T09:00:00Z",
  last_joined: "2026-12-24T14:02:00Z",
  thehive_url: "https://hive.meridian.example/alerts/~42/details",
  outside_scope: 1,
  members: [
    { case_id: 1207, joined_at: "2026-12-24T14:02:00Z", subject: "Your invoice is overdue", verdict: "Dangerous", status: "Done" },
    { case_id: 1201, joined_at: "2026-12-24T13:40:00Z", subject: "Invoice reminder", verdict: null, status: "On Going" },
  ],
};

const show = () =>
  renderWithProviders(<CampaignDetailPage />, { routePath: "/campaigns/:ref", initialPath: "/campaigns/261224-abcde" });

describe("CampaignDetailPage", () => {
  beforeEach(() => {
    stubMatchMedia();
    vi.mocked(getMe).mockResolvedValue(fixtureMe);
    vi.mocked(getCampaignDetail).mockReset().mockResolvedValue(detail);
  });
  afterEach(() => vi.unstubAllGlobals());

  it("shows the campaign, its mails and when it was updated", async () => {
    show();
    expect(await screen.findByRole("heading", { level: 1, name: "Invoice overdue" })).toBeInTheDocument();
    expect(getCampaignDetail).toHaveBeenCalledWith("261224-abcde");
    expect(screen.getByText(/3 mails · 1 dangerous/)).toBeInTheDocument();
    expect(screen.getByText("Invoice reminder")).toBeInTheDocument();
    expect(screen.getByText("Not finished")).toBeInTheDocument();
    expect(screen.getByText(/1 mail is outside your scope/)).toBeInTheDocument();
    expect(screen.getByText(/^Updated .* UTC$/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open in TheHive" })).toHaveAttribute("href", detail.thehive_url);
    expect(await screen.findByRole("link", { name: "#1207" })).toHaveAttribute("href", "/investigation?open=1207");
  });

  it("shows case numbers without links to someone who cannot investigate", async () => {
    vi.mocked(getMe).mockResolvedValue({ ...fixtureMe, permissions: ["view_stats"] });
    show();
    expect(await screen.findByText("#1207")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "#1207" })).not.toBeInTheDocument();
  });

  it("says when the campaign does not exist", async () => {
    vi.mocked(getCampaignDetail).mockRejectedValue({ response: { status: 404 } });
    show();
    expect(await screen.findByText("Campaign not found.")).toBeInTheDocument();
  });

  it("stops asking for a campaign that does not exist", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    vi.mocked(getCampaignDetail).mockRejectedValue({ response: { status: 404 } });
    show();
    await screen.findByText("Campaign not found.");
    await vi.advanceTimersByTimeAsync(65_000);
    expect(getCampaignDetail).toHaveBeenCalledTimes(1);
    vi.useRealTimers();
  });

  it("keeps the last data on screen when a refresh fails", async () => {
    show();
    await screen.findByText("Invoice reminder");
    vi.mocked(getCampaignDetail).mockRejectedValue(new Error("down"));
    screen.getByRole("button", { name: "Refresh" }).click();
    expect(await screen.findByText(/Could not refresh/)).toBeInTheDocument();
    expect(screen.getByText("Invoice reminder")).toBeInTheDocument();
  });
});
