import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { page } from "vitest/browser";
import { QueryClient } from "@tanstack/react-query";
import { createTestQueryClient, renderWithProviders } from "@/test/utils";
import {
  fixtureMeSuperuser,
  fixtureSettingsList,
  fixtureFeederStatus,
  fixtureAnalyzers,
} from "@/test/fixtures";

vi.mock("@/api/auth", () => ({
  getMe: vi.fn(),
  hydrateColorsAfterSso: vi.fn(),
  hydrateAppearanceFromMe: vi.fn(),
}));

vi.mock("@/features/settings/api", () => ({
  fetchAnalysisOptions: vi.fn(async () => [
    { key: "url_analysis.enabled", group: "URL analysis", label: "Group similar links", help: "Help.", kind: "bool",
      choices: [], minimum: null, maximum: null, confirm: [], value: true, default: true, changed: false, last_change: null },
    { key: "scoring.recheck_mode", group: "Re-checks", label: "Verdict re-checks", help: "Help.", kind: "choice",
      choices: ["off", "enforce"], minimum: null, maximum: null, confirm: ["enforce"], value: "off", default: "off",
      changed: false, last_change: null },
  ]),
  fetchStorage: vi.fn(async () => ({
    provider: "s3", endpoint: "rustfs:9000", public_address: "", region: "", secure: false, sign_in: "keys", universe_domain: "",
    buckets: [{ purpose: "Avatars", name: "suspicious-avatars" }],
  })),
  testStorage: vi.fn(), saveStorage: vi.fn(),
  fetchBrandingImages: vi.fn(async () => [
    { slot: "company", label: "Company logo", help: "Help.", image: "", uploaded: false, last_change: null },
  ]),
  uploadBrandingImage: vi.fn(),
  resetBrandingImage: vi.fn(),
  saveAnalysisOption: vi.fn(),
  resetAnalysisOption: vi.fn(),
  listItems: vi.fn(),
  addItems: vi.fn(),
  removeItem: vi.fn(),
  setIncludeSubdomains: vi.fn(),
  WATCH_FIELDS: ["subject", "body", "sender", "url", "attachment"],
  listWatchRules: vi.fn(async () => []),
  listConsistencyReview: vi.fn(async () => ({ days: 28, counts: { total: 0, false_alarm: 0, confirmed: 0, unreviewed: 0 }, truncated: false, results: [] })),
  markConsistencyReview: vi.fn(),
  createWatchRule: vi.fn(),
  updateWatchRule: vi.fn(),
  deleteWatchRule: vi.fn(),
  testWatchRule: vi.fn(),
  addFromFile: vi.fn(),
  fetchListHistory: vi.fn(),
  getFeederStatus: vi.fn(),
  setFeederStatus: vi.fn(),
  fetchMailboxes: vi.fn(),
  fetchOutgoingMail: vi.fn(),
  saveOutgoingMail: vi.fn(),
  testOutgoingMail: vi.fn(),
  fetchSignIn: vi.fn(),
  saveSignIn: vi.fn(),
  testSignIn: vi.fn(),
  saveMailbox: vi.fn(),
  deleteMailbox: vi.fn(),
  testMailbox: vi.fn(),
  fetchFeederOptions: vi.fn(),
  saveFeederOption: vi.fn(),
  resetFeederOption: vi.fn(),
  getFeederHealth: vi.fn(),
  listAnalyzers: vi.fn(),
  updateAnalyzerWeight: vi.fn(),
}));

vi.mock("@/features/settings/components/connectors", () => ({
  listConnectors: vi.fn().mockResolvedValue({ connectors: [], load_errors: {} }),
  setConnectorEnabled: vi.fn(),
  getConnectorConfig: vi.fn().mockResolvedValue({}),
  putConnectorConfig: vi.fn(),
  testConnector: vi.fn(),
  listDeliveries: vi.fn().mockResolvedValue([]),
  getEnabledConnectors: vi.fn().mockResolvedValue([]),
}));

vi.mock("@/features/aiModel/api", () => ({}));


import { getMe } from "@/api/auth";
import {
  listItems,
  getFeederStatus,
  getFeederHealth,
  listAnalyzers,
} from "@/features/settings/api";
import { getEnabledConnectors } from "@/features/settings/components/connectors";
import SettingsPage from "../SettingsPage";
import { permissionsFor } from "@/test/permissions";
void getFeederStatus;

const ROUTE = "settings/:section?";

function open(path: string, queryClient?: QueryClient) {
  return renderWithProviders(<SettingsPage />, { initialPath: path, routePath: ROUTE, queryClient });
}

describe("SettingsPage - Test Suite", () => {
  beforeEach(async () => {
    // Desktop rail; the phone picker is covered separately.
    await page.viewport(1280, 900);
    vi.mocked(getMe).mockResolvedValue(fixtureMeSuperuser);
    vi.mocked(listItems).mockResolvedValue(fixtureSettingsList as never);
    vi.mocked(getFeederStatus).mockResolvedValue(fixtureFeederStatus);
    vi.mocked(getFeederHealth).mockResolvedValue({ online: true, last_successful_poll: null, emails_processed_total: 0, errors_total: 0, stale_seconds: 0, stale: false, checked_at: 0, error: null });
    vi.mocked(listAnalyzers).mockResolvedValue(fixtureAnalyzers);
  });

  describe("Access", () => {
    it("calls getMe on mount", async () => {
      open("/settings");
      await waitFor(() => expect(getMe).toHaveBeenCalled());
    });

    it("shows Not authorized for a user outside Admin and CERT", async () => {
      vi.mocked(getMe).mockResolvedValue({ ...fixtureMeSuperuser, groups: ["Analyst"], permissions: permissionsFor(["Analyst"]) });
      open("/settings");
      expect(await screen.findByText(/not authorized/i)).toBeInTheDocument();
    });
  });

  describe("Sections by URL", () => {
    it("redirects bare /settings to the first section without adding a history entry", async () => {
      const { router } = open("/settings");
      await waitFor(() => expect(router!.state.location.pathname).toBe("/settings/domains_allow"));
      expect(router!.state.historyAction).toBe("REPLACE");
      expect(await screen.findByRole("heading", { level: 2, name: "Domains allowlist" })).toBeInTheDocument();
    });

    it("opens the section named in the URL", async () => {
      open("/settings/scoring");
      expect(await screen.findByRole("heading", { level: 2, name: "Analyzer scoring" })).toBeInTheDocument();
    });

    it("redirects an unknown section to the first", async () => {
      const { router } = open("/settings/nope");
      await waitFor(() => expect(router!.state.location.pathname).toBe("/settings/domains_allow"));
      expect(await screen.findByRole("heading", { level: 2, name: "Domains allowlist" })).toBeInTheDocument();
    });

    it("tolerates a trailing slash", async () => {
      open("/settings/scoring/");
      expect(await screen.findByRole("heading", { level: 2, name: "Analyzer scoring" })).toBeInTheDocument();
    });

    it("changes the URL when a nav item is clicked and Back restores the previous section", async () => {
      const user = userEvent.setup();
      const { router } = open("/settings/domains_allow");
      const nav = await screen.findByRole("navigation", { name: "Settings sections" });
      await user.click(within(nav).getByRole("link", { name: "Connectors" }));
      await waitFor(() => expect(router!.state.location.pathname).toBe("/settings/connectors"));
      expect(await screen.findByRole("heading", { level: 2, name: "Connectors" })).toBeInTheDocument();
      await router!.navigate(-1);
      await waitFor(() => expect(router!.state.location.pathname).toBe("/settings/domains_allow"));
      expect(await screen.findByRole("heading", { level: 2, name: "Domains allowlist" })).toBeInTheDocument();
    });
  });

  describe("Navigation", () => {
    it("groups sections under the five labels with aria-current only on the active item", async () => {
      open("/settings/scoring");
      const nav = await screen.findByRole("navigation", { name: "Settings sections" });
      for (const label of ["Detection lists", "Access", "Ingestion", "Scoring", "Integrations"]) {
        expect(within(nav).getByText(label)).toBeInTheDocument();
      }
      expect(within(nav).queryAllByRole("heading")).toHaveLength(0);
      const current = within(nav)
        .getAllByRole("link")
        .filter((a) => a.getAttribute("aria-current") === "page");
      expect(current).toHaveLength(1);
      expect(current[0]).toHaveAccessibleName("Analyzer scoring");
    });

    it("uses a labelled picker on a phone", async () => {
      await page.viewport(390, 800);
      const { router } = open("/settings/domains_allow");
      expect(await screen.findByRole("heading", { level: 1, name: "Settings" })).toBeInTheDocument();
      expect(screen.queryByRole("navigation", { name: "Settings sections" })).not.toBeInTheDocument();
      const picker = await screen.findByLabelText("Settings section");
      await userEvent.selectOptions(picker, "scoring");
      await waitFor(() => expect(router!.state.location.pathname).toBe("/settings/scoring"));
    });
  });

  describe("Header", () => {
    it("has one h1, a subtitle naming every area, and no avatar or Admin console card", async () => {
      open("/settings");
      const h1 = await screen.findByRole("heading", { level: 1, name: "Settings" });
      expect(screen.getAllByRole("heading", { level: 1 })).toHaveLength(1);
      const subtitle = h1.parentElement!.textContent ?? "";
      for (const word of ["lists", "access", "feeder", "scoring", "connectors"]) {
        expect(subtitle.toLowerCase()).toContain(word);
      }
      expect(screen.queryByText(/admin console/i)).not.toBeInTheDocument();
      expect(document.querySelector(".MuiAvatar-root")).toBeNull();
    });

    it("has a single Refresh that invalidates settings, connectors, config and deliveries", async () => {
      const user = userEvent.setup();
      const qc = createTestQueryClient();
      const spy = vi.spyOn(qc, "invalidateQueries");
      open("/settings", qc);
      const refresh = await screen.findAllByRole("button", { name: /refresh/i });
      expect(refresh).toHaveLength(1);
      await user.click(refresh[0]);
      const filters = spy.mock.calls.map((c) => c[0]);
      const predicate = filters.find((f) => f?.predicate)?.predicate;
      expect(predicate).toBeTypeOf("function");
      const hit = (key: unknown[]) => predicate!({ queryKey: key } as never);
      expect(hit(["settings", "list", "domains_allow"])).toBe(true);
      expect(hit(["connectors"])).toBe(true);
      expect(hit(["connector-config", "misp"])).toBe(true);
      expect(hit(["connector-deliveries", "misp"])).toBe(true);
      expect(hit(["feeder", "health"])).toBe(true);
      expect(hit(["me"])).toBe(false);
    });

    it("shows the status strip", async () => {
      open("/settings");
      expect(await screen.findByText("Enabled")).toBeInTheDocument();
    });
  });

  describe("Heading outline", () => {
    it("has h1 then a single panel h2 without per-panel refresh", async () => {
      open("/settings/email_feeder");
      await screen.findByRole("heading", { level: 2, name: "Email feeder" });
      expect(screen.getAllByRole("heading", { level: 2 })).toHaveLength(1);
    });
  });
});

describe("SettingsPage - AI model section visibility", () => {
  beforeEach(async () => {
    await page.viewport(1280, 900);
    vi.mocked(getMe).mockResolvedValue(fixtureMeSuperuser);
    vi.mocked(listItems).mockResolvedValue(fixtureSettingsList as never);
    vi.mocked(getFeederStatus).mockResolvedValue(fixtureFeederStatus);
    vi.mocked(getFeederHealth).mockResolvedValue({ online: true, last_successful_poll: null, emails_processed_total: 0, errors_total: 0, stale_seconds: 0, stale: false, checked_at: 0, error: null });
    vi.mocked(listAnalyzers).mockResolvedValue(fixtureAnalyzers);
    vi.mocked(getEnabledConnectors).mockResolvedValue(["ai_model"]);
  });

  const navLink = () =>
    within(screen.getByRole("navigation", { name: "Settings sections" })).queryByRole("link", { name: "AI model" });

  it("lists the section for an Admin while the connector is enabled, and opens it", async () => {
    const { router } = open("/settings/ai_model");
    expect(await screen.findByRole("heading", { name: "AI model", level: 2 })).toBeInTheDocument();
    expect(navLink()).not.toBeNull();
    expect(router!.state.location.pathname).toBe("/settings/ai_model");
  });

  it("hides it from a CERT-only user and redirects its URL", async () => {
    vi.mocked(getMe).mockResolvedValue({ ...fixtureMeSuperuser, groups: ["CERT"], permissions: permissionsFor(["CERT"]) });
    const { router } = open("/settings/ai_model");
    await waitFor(() => expect(router!.state.location.pathname).toBe("/settings/domains_allow"));
    await screen.findByRole("navigation", { name: "Settings sections" });
    expect(navLink()).toBeNull();
  });

  it("hides it while the connector is disabled and redirects its URL", async () => {
    vi.mocked(getEnabledConnectors).mockResolvedValue([]);
    const { router } = open("/settings/ai_model");
    await waitFor(() => expect(router!.state.location.pathname).toBe("/settings/domains_allow"));
    await screen.findByRole("navigation", { name: "Settings sections" });
    expect(navLink()).toBeNull();
  });

  it("appears without a reload once the enabledConnectors query is invalidated", async () => {
    vi.mocked(getEnabledConnectors).mockResolvedValue([]);
    const queryClient = createTestQueryClient();
    open("/settings/connectors", queryClient);
    await screen.findByRole("navigation", { name: "Settings sections" });
    expect(navLink()).toBeNull();
    vi.mocked(getEnabledConnectors).mockResolvedValue(["ai_model"]);
    await queryClient.invalidateQueries({ queryKey: ["enabledConnectors"] });
    await waitFor(() => expect(navLink()).not.toBeNull());
  });
});
