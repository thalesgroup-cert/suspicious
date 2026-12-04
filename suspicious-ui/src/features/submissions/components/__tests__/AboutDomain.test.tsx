import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { renderWithProviders } from "@/test/utils";
import { api } from "@/api/client";
import { AboutDomain, AboutDomainsBar } from "../AboutDomain";

vi.mock("@/api/client", () => ({ api: { get: vi.fn() } }));

const monitored = {
  kind: "monitored", domain: "evil.test", rating: 5, rating_label: "Malicious (registered)",
  details: { registrar: "Reg Inc", takedown_request: true, udrp_status: "pending" },
};
const row = (extra = {}) => ({
  domain: "evil.test", url_ids: [1, 2], lines: ["Our security team has flagged this domain as suspicious."], ...extra,
});
const reply = (body: unknown) => vi.mocked(api.get).mockResolvedValue({ data: body });

describe("AboutDomain", () => {
  beforeEach(() => vi.mocked(api.get).mockReset());

  it("shows nothing while the Watcher connectors are off", async () => {
    reply({ enabled: false, elevated: false, domains: [] });
    renderWithProviders(<AboutDomain submissionId={7} urlIds={[1]} />);
    await vi.waitFor(() => expect(api.get).toHaveBeenCalledWith("/submissions/7/about-domains/"));
    expect(screen.queryByRole("button", { name: /about this domain/i })).toBeNull();
  });

  it("shows nothing for a group Watcher does not know", async () => {
    reply({ enabled: true, elevated: false, domains: [row({ url_ids: [9] })] });
    renderWithProviders(<AboutDomain submissionId={7} urlIds={[1]} />);
    await vi.waitFor(() => expect(api.get).toHaveBeenCalled());
    expect(screen.queryByRole("button", { name: /about this domain/i })).toBeNull();
  });

  it("shows nothing when the request fails", async () => {
    vi.mocked(api.get).mockRejectedValueOnce(new Error("boom"));
    renderWithProviders(<AboutDomain submissionId={8} urlIds={[1]} />);
    await vi.waitFor(() => expect(api.get).toHaveBeenCalled());
    await new Promise((r) => setTimeout(r, 50));
    expect(screen.queryByRole("button", { name: /about this domain/i })).toBeNull();
  });

  it("gives a reporter the sentences and nothing more", async () => {
    reply({ enabled: true, elevated: false, domains: [row()] });
    renderWithProviders(<AboutDomain submissionId={7} urlIds={[1]} />);
    await userEvent.click(await screen.findByRole("button", { name: /about this domain/i }));
    expect(await screen.findByText("Our security team has flagged this domain as suspicious.")).toBeInTheDocument();
    expect(screen.queryByText(/registrar/i)).toBeNull();
    expect(screen.queryByText(/takedown/i)).toBeNull();
  });

  it("gives an analyst the details as well", async () => {
    reply({ enabled: true, elevated: true, domains: [row({ details: [monitored] })] });
    renderWithProviders(<AboutDomain submissionId={7} urlIds={[2]} />);
    await userEvent.click(await screen.findByRole("button", { name: /about this domain/i }));
    expect(await screen.findByText("5: Malicious (registered)")).toBeInTheDocument();
    expect(screen.getByText("Registrar")).toBeInTheDocument();
    expect(screen.getByText("Reg Inc")).toBeInTheDocument();
    expect(screen.getByText("Takedown requested")).toBeInTheDocument();
    expect(screen.getByText("Yes")).toBeInTheDocument();
    expect(screen.getByText("Our security team has flagged this domain as suspicious.")).toBeInTheDocument();
  });

  it("names what a look-alike imitates, for analysts", async () => {
    reply({
      enabled: true, elevated: true,
      domains: [row({ lines: ["This domain looks like one of ours."], details: [{ kind: "detection", domain: "evil.test", status: "confirmed", source: "dnstwist", corporate: "ours.test" }] })],
    });
    renderWithProviders(<AboutDomain submissionId={7} urlIds={[1]} />);
    await userEvent.click(await screen.findByRole("button", { name: /about this domain/i }));
    expect(await screen.findByText("ours.test")).toBeInTheDocument();
    expect(screen.getByText("confirmed")).toBeInTheDocument();
  });

  it("ignores a malformed answer", async () => {
    reply({ enabled: true, domains: [null, { nope: 1 }, { domain: "x", url_ids: [1] }] });
    renderWithProviders(<AboutDomain submissionId={7} urlIds={[1]} />);
    expect(await screen.findByRole("button", { name: /about this domain/i })).toBeInTheDocument();
  });

  describe("AboutDomainsBar (the Investigation view, no URL groups)", () => {
    it("lists every domain Watcher knows, one button each, and opens the details for an analyst", async () => {
      reply({
        enabled: true, elevated: true,
        domains: [
          row({ details: [monitored] }),
          { domain: "ours.test", url_ids: [3], lines: ["This is one of our organisation's own domains."], details: [{ kind: "legitimate", domain: "ours.test" }] },
        ],
      });
      renderWithProviders(<AboutDomainsBar caseId={11} />);
      expect(await screen.findByText("Known to Watcher")).toBeInTheDocument();
      expect(api.get).toHaveBeenCalledWith("/submissions/11/about-domains/");
      expect(screen.getByRole("button", { name: "About ours.test" })).toBeInTheDocument();
      await userEvent.click(screen.getByRole("button", { name: "About evil.test" }));
      expect(await screen.findByText("5: Malicious (registered)")).toBeInTheDocument();
      expect(screen.getByText("Reg Inc")).toBeInTheDocument();
      expect(screen.queryByText("This is one of our organisation's own domains.")).toBeNull(); // only the clicked domain
    });

    it("renders nothing while the connectors are off or Watcher knows none of the domains", async () => {
      reply({ enabled: false, elevated: true, domains: [] });
      const { container, unmount } = renderWithProviders(<AboutDomainsBar caseId={11} />);
      await vi.waitFor(() => expect(api.get).toHaveBeenCalled());
      expect(screen.queryByText("Known to Watcher")).toBeNull();
      unmount();
      reply({ enabled: true, elevated: true, domains: [] });
      renderWithProviders(<AboutDomainsBar caseId={12} />);
      await vi.waitFor(() => expect(api.get).toHaveBeenCalledTimes(2));
      expect(screen.queryByText("Known to Watcher")).toBeNull();
      expect(container).toBeTruthy();
    });
  });
});
