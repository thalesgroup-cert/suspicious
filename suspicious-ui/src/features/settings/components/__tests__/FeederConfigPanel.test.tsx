import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { renderWithProviders } from "@/test/utils";

vi.mock("@/features/settings/api", () => ({
  getFeederStatus: vi.fn(),
  setFeederStatus: vi.fn(),
  getFeederHealth: vi.fn(),
  fetchMailboxes: vi.fn(),
  saveMailbox: vi.fn(),
  deleteMailbox: vi.fn(),
  testMailbox: vi.fn(),
  fetchFeederOptions: vi.fn(),
  saveFeederOption: vi.fn(),
  resetFeederOption: vi.fn(),
}));
vi.mock("@/api/auth", () => ({ getMe: vi.fn() }));

import { getMe } from "@/api/auth";
import {
  deleteMailbox, fetchFeederOptions, fetchMailboxes, getFeederHealth, getFeederStatus, saveFeederOption,
  saveMailbox, testMailbox, type Mailbox,
} from "@/features/settings/api";
import { FeederPanel } from "@/features/settings/components/FeederPanel";

const BOX: Mailbox = {
  id: 3, name: "phishing", enabled: true, host: "imap.corp.example", port: 993, encryption: "tls",
  login: "u@corp.example", folder: "INBOX", ca_cert: "", client_cert: "", has_password: true, has_client_key: false,
};
const INTERVAL = {
  key: "feeder.check_interval_seconds", group: "Feeder", label: "Check interval (seconds)", help: "How often.",
  kind: "int" as const, choices: [], minimum: 5, maximum: 3600, confirm: [], value: 10, default: 10, changed: false,
  last_change: null,
};
const as = (...permissions: string[]) => vi.mocked(getMe).mockResolvedValue({ permissions } as never);
const admin = () => as("manage_settings", "manage_feeder");
const open = () => renderWithProviders(<FeederPanel />);

describe("Feeder configuration", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    admin();
    vi.mocked(getFeederStatus).mockResolvedValue({ enabled: true });
    vi.mocked(getFeederHealth).mockResolvedValue({
      online: true, last_successful_poll: null, emails_processed_total: 0, errors_total: 0, stale_seconds: 0,
      stale: false, checked_at: 1000, error: null,
      checks: { imap: { ok: true, configured: 1, healthy: 1, last_ok: { phishing: 940 }, errors: {} } },
    } as never);
    vi.mocked(fetchMailboxes).mockResolvedValue([BOX]);
    vi.mocked(fetchFeederOptions).mockResolvedValue([INTERVAL]);
    vi.mocked(saveMailbox).mockResolvedValue(BOX);
    vi.mocked(deleteMailbox).mockResolvedValue(undefined);
    vi.mocked(testMailbox).mockResolvedValue({ ok: true, step: "", error: "" });
    vi.mocked(saveFeederOption).mockResolvedValue({ ...INTERVAL, value: 30, changed: true });
  });

  it("shows a CERT user the switch and nothing to configure", async () => {
    as("manage_settings");
    open();
    const toggle = await screen.findByRole("switch", { name: "Email feeder" });
    await waitFor(() => expect(toggle).toBeChecked());
    await waitFor(() => expect(getMe).toHaveBeenCalled());
    expect(screen.queryByRole("button", { name: "Add mailbox" })).not.toBeInTheDocument();
    expect(fetchMailboxes).not.toHaveBeenCalled();
    expect(fetchFeederOptions).not.toHaveBeenCalled();
  });

  it("lists a mailbox with its last check", async () => {
    open();
    const row = await screen.findByRole("group", { name: "Mailbox phishing" });
    expect(within(row).getByText("imap.corp.example:993, folder INBOX")).toBeInTheDocument();
    expect(within(row).getByText("Last check: OK, 1 min ago")).toBeInTheDocument();
    expect(within(row).getByRole("switch", { name: "Read phishing" })).toBeChecked();
  });

  it.each([
    ["MailboxConnectionError", "Last check: could not connect to the mailbox. Test it to see why."],
    ["KeyError", "Last check: failed. See the email feeder's logs."],
  ])("says in words why the last check failed (%s)", async (error, text) => {
    vi.mocked(getFeederHealth).mockResolvedValue({
      online: true, checked_at: 1000, checks: { imap: { errors: { phishing: error } } },
    } as never);
    open();
    const row = await screen.findByRole("group", { name: "Mailbox phishing" });
    await waitFor(() => expect(within(row).getByText(text)).toBeInTheDocument());
  });

  it("warns that adding one replaces the mailboxes of the feeder's own file", async () => {
    vi.mocked(fetchMailboxes).mockResolvedValue([]);
    open(); // the health answer says the feeder reads one mailbox
    expect(await screen.findByText(/reading mailboxes from its own config\.json/)).toBeInTheDocument();
    expect(screen.queryByText("No mailbox yet: no mail is being collected.")).not.toBeInTheDocument();
  });

  it("says when nothing is collected", async () => {
    vi.mocked(fetchMailboxes).mockResolvedValue([]);
    vi.mocked(getFeederHealth).mockResolvedValue({ online: false, error: "unreachable" } as never);
    open();
    expect(await screen.findByText("No mailbox yet: no mail is being collected.")).toBeInTheDocument();
  });

  it("adds a mailbox with what was typed", async () => {
    open();
    await userEvent.click(await screen.findByRole("button", { name: "Add mailbox" }));
    await userEvent.type(screen.getByLabelText("Name"), "second");
    await userEvent.type(screen.getByLabelText("Server"), "mail.corp.example");
    await userEvent.type(screen.getByLabelText("Login"), "s@corp.example");
    await userEvent.type(screen.getByLabelText("Password"), "pw");
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(saveMailbox).toHaveBeenCalledWith(null, expect.objectContaining({
      name: "second", host: "mail.corp.example", port: 993, encryption: "tls", login: "s@corp.example",
      password: "pw", folder: "INBOX",
    })));
  });

  it("keeps the stored password unless the server changes", async () => {
    open();
    await userEvent.click(await screen.findByRole("button", { name: "Edit phishing" }));
    await userEvent.clear(screen.getByLabelText("Folder"));
    await userEvent.type(screen.getByLabelText("Folder"), "Reports");
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(saveMailbox).toHaveBeenCalled());
    expect(vi.mocked(saveMailbox).mock.calls[0][1]).not.toHaveProperty("password");
  });

  it("asks for the password again when the server changes", async () => {
    open();
    await userEvent.click(await screen.findByRole("button", { name: "Edit phishing" }));
    await userEvent.type(screen.getByLabelText("Server"), ".other");
    expect(screen.getByText("Enter the password again to change the server.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
  });

  it("shows why a test failed, and warns about no encryption", async () => {
    vi.mocked(testMailbox).mockResolvedValue({ ok: false, step: "login", error: "The server refused the login." });
    open();
    await userEvent.click(await screen.findByRole("button", { name: "Edit phishing" }));
    await userEvent.click(screen.getByRole("button", { name: "Test" }));
    expect(await screen.findByText("The server refused the login.")).toBeInTheDocument();
    expect(testMailbox).toHaveBeenCalledWith(expect.objectContaining({ id: 3 }));
    await userEvent.click(screen.getByRole("combobox", { name: "Encryption" }));
    await userEvent.click(screen.getByRole("option", { name: "None" }));
    expect(screen.getByText("Without encryption the password is sent in clear.")).toBeInTheDocument();
  });

  it("deletes only after asking", async () => {
    open();
    await userEvent.click(await screen.findByRole("button", { name: "Delete phishing" }));
    expect(deleteMailbox).not.toHaveBeenCalled();
    await userEvent.click(screen.getByRole("button", { name: "Delete" }));
    await waitFor(() => expect(deleteMailbox).toHaveBeenCalledWith(3));
  });

  it("saves an option", async () => {
    open();
    const field = await screen.findByRole("textbox", { name: "Check interval (seconds)" });
    await userEvent.clear(field);
    await userEvent.type(field, "30");
    await userEvent.click(screen.getByRole("button", { name: "Save Check interval (seconds)" }));
    await waitFor(() => expect(saveFeederOption).toHaveBeenCalledWith("feeder.check_interval_seconds", 30));
  });
});
