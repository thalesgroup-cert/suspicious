import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { renderWithProviders } from "@/test/utils";
import { api } from "@/api/client";
import { WatcherFindings } from "../WatcherFindings";
import { WatcherPreview } from "../WatcherPreview";
import { useWatcherTab } from "../../useAboutDomains";

vi.mock("@/api/client", () => ({ api: { get: vi.fn() } }));

const monitored = { kind: "monitored", domain: "evil.test", rating: 5, rating_label: "Malicious (registered)", details: { registrar: "Reg Inc" } };
const indicators = (elevated: boolean) => [
  {
    domain: "login.evil.test", sources: [{ kind: "url", value: "https://login.evil.test/x" }, { kind: "sender", value: "boss@login.evil.test" }],
    lines: ["Our security team has flagged this domain as suspicious."], ...(elevated ? { details: [monitored] } : {}),
  },
  { domain: "ours.test", sources: [{ kind: "domain", value: "ours.test" }], lines: ["This is one of our organisation's own domains."] },
  { domain: "b.test", sources: [{ kind: "url", value: "http://b.test/" }], lines: ["Our security team monitors this domain."] },
  { domain: "c.test", sources: [{ kind: "url", value: "http://c.test/" }], lines: ["Our security team monitors this domain."] },
];
const reply = (body: unknown) => vi.mocked(api.get).mockResolvedValue({ data: body });

function Probe({ id }: { id?: number }) {
  const t = useWatcherTab(id);
  return <span>{t.show ? `tab:${t.count}` : "no-tab"}</span>;
}

describe("Watcher tab", () => {
  beforeEach(() => vi.mocked(api.get).mockReset());

  it("the tab exists only when Watcher knows a domain, and asks nothing without a case", async () => {
    reply({ enabled: true, elevated: false, domains: [], indicators: indicators(false) });
    const { unmount } = renderWithProviders(<Probe id={7} />);
    expect(await screen.findByText("tab:4")).toBeInTheDocument();
    unmount();
    reply({ enabled: false, elevated: false, domains: [], indicators: [] });
    renderWithProviders(<Probe id={8} />);
    await vi.waitFor(() => expect(api.get).toHaveBeenCalledTimes(2));
    expect(screen.getByText("no-tab")).toBeInTheDocument();
    renderWithProviders(<Probe />);
    expect(api.get).toHaveBeenCalledTimes(2);
  });

  it("lists each domain with where it appears and, for a reporter, only the sentence", async () => {
    reply({ enabled: true, elevated: false, domains: [], indicators: indicators(false) });
    renderWithProviders(<WatcherFindings caseId={7} />);
    const list = await screen.findByRole("list", { name: "Domains known to Watcher" });
    expect(list.querySelectorAll("li")).toHaveLength(4);
    expect(screen.getByText("login.evil.test")).toBeInTheDocument();
    expect(screen.getByText("Link: https://login.evil.test/x")).toBeInTheDocument();
    expect(screen.getByText("Sender: boss@login.evil.test")).toBeInTheDocument();
    expect(screen.getByText("Domain in the mail: ours.test")).toBeInTheDocument();
    expect(screen.getByText("Our security team has flagged this domain as suspicious.")).toBeInTheDocument();
    expect(screen.queryByText("Reg Inc")).toBeNull();
    expect(screen.queryByText(/analysts/)).toBeNull();
  });

  it("gives an analyst the details too", async () => {
    reply({ enabled: true, elevated: true, domains: [], indicators: indicators(true) });
    renderWithProviders(<WatcherFindings caseId={7} />);
    expect(await screen.findByText("5: Malicious (registered)")).toBeInTheDocument();
    expect(screen.getByText("Reg Inc")).toBeInTheDocument();
    expect(screen.getByText(/shown to analysts/)).toBeInTheDocument();
  });

  it("says so when Watcher knows nothing", async () => {
    reply({ enabled: true, elevated: false, domains: [], indicators: [] });
    renderWithProviders(<WatcherFindings caseId={7} />);
    expect(await screen.findByText("Watcher does not know any domain of this submission.")).toBeInTheDocument();
  });

  it("the Overview preview shows the first three, counts all, and opens the tab", async () => {
    reply({ enabled: true, elevated: false, domains: [], indicators: indicators(false) });
    const onOpen = vi.fn();
    renderWithProviders(<WatcherPreview caseId={7} onOpen={onOpen} />);
    expect(await screen.findByText("4 domains of this submission are known to Watcher.")).toBeInTheDocument();
    expect(screen.getByText("login.evil.test")).toBeInTheDocument();
    expect(screen.queryByText("c.test")).toBeNull(); // only three are previewed
    await userEvent.click(screen.getByRole("button", { name: "See all 4 in the Watcher tab" }));
    expect(onOpen).toHaveBeenCalledOnce();
  });

  it("the preview says 'is' for one domain and is absent when off or empty", async () => {
    reply({ enabled: true, elevated: false, domains: [], indicators: indicators(false).slice(0, 1) });
    const { unmount } = renderWithProviders(<WatcherPreview caseId={7} onOpen={() => {}} />);
    expect(await screen.findByText("1 domain of this submission is known to Watcher.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Open the Watcher tab" })).toBeInTheDocument();
    unmount();
    reply({ enabled: false, elevated: false, domains: [], indicators: [] });
    const { container } = renderWithProviders(<WatcherPreview caseId={9} onOpen={() => {}} />);
    await vi.waitFor(() => expect(api.get).toHaveBeenCalledTimes(2));
    expect(container.textContent).toBe("");
  });
});
