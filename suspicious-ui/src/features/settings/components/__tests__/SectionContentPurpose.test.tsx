import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen } from "@testing-library/react";
import { renderWithProviders } from "@/test/utils";

vi.mock("@/features/settings/api", async (orig) => ({
  ...(await orig<typeof import("@/features/settings/api")>()),
  listItems: vi.fn().mockResolvedValue([]),
}));

import { SECTIONS, SectionContent } from "../sections";

const PURPOSES: Record<string, string> = {
  domains_allow: "URLs on these domains are treated as safe and skip analysis. A deny, Watcher or campaign domain wins over an allow entry.",
  domains_deny: "A domain on this list is marked dangerous when it appears in a submitted email.",
  emails_files_allow: "Files with these hashes are treated as safe and skip analysis.",
  filetypes_allow: "Every file of a listed type is treated as safe and skips analysis, whatever it contains.",
  ips_allow: "IP addresses on this list are treated as safe and skip analysis.",
};

describe("list purpose sentence", () => {
  beforeEach(() => vi.clearAllMocks());

  it("states the simulation purpose for the campaign domains list", async () => {
    const section = SECTIONS.find((s) => s.key === "campaign_domains_allow")!;
    renderWithProviders(<SectionContent section={section} />);
    expect(
      await screen.findByText("Authorized phishing simulations: still scored Dangerous, never shared to MISP."),
    ).toBeInTheDocument();
  });

  it("words the campaign domains subtitle as the same simulation purpose, not as a general allow-list", () => {
    const section = SECTIONS.find((s) => s.key === "campaign_domains_allow")!;
    expect(section.subtitle).toBe("Domains of authorized phishing simulations.");
  });

  for (const [key, sentence] of Object.entries(PURPOSES)) {
    it(`renders the documented sentence for ${key}`, async () => {
      const section = SECTIONS.find((s) => s.key === key)!;
      renderWithProviders(<SectionContent section={section} />);
      expect(await screen.findByText(sentence)).toBeInTheDocument();
      expect(screen.queryByText(/Authorized phishing simulations/)).not.toBeInTheDocument();
      // The page already renders the h2; the panel must not add a second one.
      expect(screen.queryAllByRole("heading", { level: 2 })).toHaveLength(0);
    });
  }
});
