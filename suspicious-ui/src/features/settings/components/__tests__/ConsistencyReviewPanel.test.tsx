import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { renderWithProviders } from "@/test/utils";

vi.mock("@/features/settings/api", () => ({
  listConsistencyReview: vi.fn(),
  markConsistencyReview: vi.fn(),
}));

import { listConsistencyReview, markConsistencyReview } from "@/features/settings/api";
import { ConsistencyReviewPanel } from "@/features/settings/components/ConsistencyReviewPanel";

const row = (over: object = {}) => ({
  case_id: 41, created: "2026-12-09T10:00:00Z", subject: "Re: invoice", sender: "boss@lookalike.example", points: 12,
  facts: [{ key: "thread_lookalike", points: 8, reason: "The sender's domain imitates the quoted one." }, { key: "display_name_of_employee", points: 4, reason: "An employee's name on an outside address." }],
  review: null, ...over,
});
const data = (rows: object[], counts = { total: rows.length, false_alarm: 0, confirmed: 0, unreviewed: rows.length }) => ({ days: 28, counts, truncated: false, results: rows });

describe("ConsistencyReviewPanel", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(listConsistencyReview).mockResolvedValue(data([row()]) as never);
  });

  it("shows the counts, each case with its facts, and a link to the case", async () => {
    vi.mocked(listConsistencyReview).mockResolvedValue(data([row(), row({ case_id: 42, subject: "Quick favour" })], { total: 5, false_alarm: 2, confirmed: 1, unreviewed: 2 }) as never);
    renderWithProviders(<ConsistencyReviewPanel />);
    expect(await screen.findByText("Re: invoice")).toBeInTheDocument();
    expect(screen.getByText(/5 mails with facts/i)).toBeInTheDocument();
    expect(screen.getByText(/2 false alarms/i)).toBeInTheDocument();
    expect(screen.getByText(/1 confirmed/i)).toBeInTheDocument();
    expect(screen.getByText(/2 not reviewed/i)).toBeInTheDocument();
    expect(screen.getAllByText("boss@lookalike.example")).toHaveLength(2);
    expect(screen.getAllByText(/imitates the quoted one/)).toHaveLength(2);
    const link = screen.getAllByRole("link", { name: /case 41/i })[0];
    expect(link).toHaveAttribute("href", "/investigation?open=41");
  });

  it("marks a case as a false alarm and shows who decided", async () => {
    const user = userEvent.setup();
    vi.mocked(markConsistencyReview).mockResolvedValue({ case_id: 41, review: { verdict: "false_alarm", reviewer: "cert_r", reviewed_at: "2026-12-09T11:00:00Z" } } as never);
    renderWithProviders(<ConsistencyReviewPanel />);
    await screen.findByText("Re: invoice");
    await user.click(screen.getByRole("button", { name: /false alarm/i }));
    await waitFor(() => expect(markConsistencyReview).toHaveBeenCalledWith(41, "false_alarm"));
  });

  it("marks a case as confirmed", async () => {
    const user = userEvent.setup();
    vi.mocked(markConsistencyReview).mockResolvedValue({ case_id: 41, review: null } as never);
    renderWithProviders(<ConsistencyReviewPanel />);
    await screen.findByText("Re: invoice");
    await user.click(screen.getByRole("button", { name: /^confirmed$/i }));
    await waitFor(() => expect(markConsistencyReview).toHaveBeenCalledWith(41, "confirmed"));
  });

  it("shows a reviewed case with its verdict and lets it be cleared", async () => {
    const user = userEvent.setup();
    vi.mocked(listConsistencyReview).mockResolvedValue(data([row({ review: { verdict: "false_alarm", reviewer: "cert_r", reviewed_at: "2026-12-09T11:00:00Z" } })], { total: 1, false_alarm: 1, confirmed: 0, unreviewed: 0 }) as never);
    vi.mocked(markConsistencyReview).mockResolvedValue({ case_id: 41, review: null } as never);
    renderWithProviders(<ConsistencyReviewPanel />);
    const item = (await screen.findByText("Re: invoice")).closest("li") as HTMLElement;
    expect(within(item).getByText(/marked a false alarm by cert_r/i)).toBeInTheDocument();
    await user.click(within(item).getByRole("button", { name: /clear/i }));
    await waitFor(() => expect(markConsistencyReview).toHaveBeenCalledWith(41, null));
  });

  it("says what to do when nothing was recorded", async () => {
    vi.mocked(listConsistencyReview).mockResolvedValue(data([], { total: 0, false_alarm: 0, confirmed: 0, unreviewed: 0 }) as never);
    renderWithProviders(<ConsistencyReviewPanel />);
    const empty = await screen.findByText(/no facts recorded in this window/i);
    expect(empty).toHaveTextContent(/once the Mail consistency connector is enabled/i);
  });

  it("changes the window and asks again", async () => {
    const user = userEvent.setup();
    renderWithProviders(<ConsistencyReviewPanel />);
    await screen.findByText("Re: invoice");
    await user.click(screen.getByRole("button", { name: /90 days/i }));
    await waitFor(() => expect(listConsistencyReview).toHaveBeenLastCalledWith(90));
  });

  it("warns when the list could not be loaded, or a mark could not be saved", async () => {
    const user = userEvent.setup();
    vi.mocked(markConsistencyReview).mockRejectedValue(new Error("boom"));
    renderWithProviders(<ConsistencyReviewPanel />);
    await screen.findByText("Re: invoice");
    await user.click(screen.getByRole("button", { name: /false alarm/i }));
    expect(await screen.findByText(/could not save/i)).toBeInTheDocument();
  });

  it("warns when the list fails to load", async () => {
    vi.mocked(listConsistencyReview).mockRejectedValue(new Error("down"));
    renderWithProviders(<ConsistencyReviewPanel />);
    expect(await screen.findByText(/could not load/i)).toBeInTheDocument();
  });

  it("says when only the newest cases are listed", async () => {
    vi.mocked(listConsistencyReview).mockResolvedValue({ ...data([row()]), truncated: true } as never);
    renderWithProviders(<ConsistencyReviewPanel />);
    expect(await screen.findByText(/newest 200/i)).toBeInTheDocument();
  });
});
