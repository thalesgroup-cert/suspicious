import { beforeEach, describe, it, expect, vi } from "vitest";
import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { renderWithProviders } from "@/test/utils";
import { SubmissionDrawer, type SubmissionDrawerProps } from "../SubmissionDrawer";
import { useAboutDomains, useWatcherTab } from "../../useAboutDomains";

vi.mock("../../useAboutDomains", () => ({ useAboutDomains: vi.fn(), useWatcherTab: vi.fn() }));

const row = { id: 18, status: "DONE", artifact: "http://x.example", created_at: "2026-09-21T10:00:00Z", tests_done: 3, type: "URL", result: "Dangerous" } as never;
const props = (): SubmissionDrawerProps => ({
  open: true, onClose: vi.fn(), row, submissionId: 18,
  details: { data: undefined, isLoading: false, isError: false } as never,
  comments: { data: [], isLoading: false } as never,
  onAddComment: vi.fn().mockResolvedValue(undefined), isAddingComment: false,
});
const known = {
  enabled: true, elevated: false, domains: [],
  indicators: [
    { domain: "evil.test", sources: [{ kind: "url", value: "http://evil.test/a" }], lines: ["Our security team has flagged this domain as suspicious."] },
    { domain: "ours.test", sources: [{ kind: "sender", value: "boss@ours.test" }], lines: ["This is one of our organisation's own domains."] },
  ],
};

describe("SubmissionDrawer, Watcher tab", () => {
  beforeEach(() => {
    vi.mocked(useWatcherTab).mockReset();
    vi.mocked(useAboutDomains).mockReset();
  });

  it("has no Watcher tab and no preview when Watcher knows nothing about the case", async () => {
    vi.mocked(useWatcherTab).mockReturnValue({ show: false, count: 0 });
    vi.mocked(useAboutDomains).mockReturnValue(undefined);
    renderWithProviders(<SubmissionDrawer {...props()} />);
    expect(await screen.findByText("#18")).toBeInTheDocument();
    expect(screen.queryByRole("tab", { name: /watcher/i })).toBeNull();
    expect(screen.queryByRole("button", { name: /watcher tab/i })).toBeNull();
  });

  it("adds a Watcher tab with the count, a preview in Overview that opens it, and the findings in it", async () => {
    vi.mocked(useWatcherTab).mockReturnValue({ show: true, count: 2 });
    vi.mocked(useAboutDomains).mockReturnValue(known as never);
    renderWithProviders(<SubmissionDrawer {...props()} />);
    expect(await screen.findByRole("tab", { name: "Watcher (2)" })).toBeInTheDocument();
    // Overview preview
    expect(screen.getByText("2 domains of this submission are known to Watcher.")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Open the Watcher tab" }));
    expect(screen.getByRole("tab", { name: "Watcher (2)" })).toHaveAttribute("aria-selected", "true");
    expect(await screen.findByRole("list", { name: "Domains known to Watcher" })).toBeInTheDocument();
    expect(screen.getByText("Sender: boss@ours.test")).toBeInTheDocument();
  });
});
