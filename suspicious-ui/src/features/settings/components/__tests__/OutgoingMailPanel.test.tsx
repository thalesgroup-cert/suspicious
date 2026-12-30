import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { renderWithProviders } from "@/test/utils";

vi.mock("@/features/settings/api", () => ({
  fetchOutgoingMail: vi.fn(),
  saveOutgoingMail: vi.fn(),
  testOutgoingMail: vi.fn(),
}));

import { fetchOutgoingMail, saveOutgoingMail, testOutgoingMail, type OutgoingMail } from "@/features/settings/api";
import { OutgoingMailPanel } from "@/features/settings/components/OutgoingMailPanel";

const SAVED: OutgoingMail = {
  smtp: { server: "smtp.corp.example", port: 587, tls: true, username: "robot@corp.example", has_password: true },
  sender: "soc@corp.example",
  content: { team_name: "Blue Team", footer: "Limited", global_domain: "corp.example", website: "" },
  templates: { acknowledgement: "Got it", review: "R {case_id} {result}", final: "F {case_id}", reassessed: "A {case_id}" },
  links: { submissions: "https://s.example/submissions", glossary: "", security_contact: "", security_text: "",
           inquiry: "", inquiry_text: "" },
  socials: { facebook: "", twitter: "", instagram: "", linkedin: "", youtube: "" },
};
const open = () => renderWithProviders(<OutgoingMailPanel />);
const server = () => screen.findByRole("textbox", { name: "Server" });

describe("Outgoing mail", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(fetchOutgoingMail).mockResolvedValue(SAVED);
    vi.mocked(saveOutgoingMail).mockResolvedValue(SAVED);
    vi.mocked(testOutgoingMail).mockResolvedValue({ ok: true, step: "", error: "", recipient: "adm@corp.example" });
  });

  it("shows what is saved, never a password", async () => {
    open();
    expect(await server()).toHaveValue("smtp.corp.example");
    expect(screen.getByLabelText("Password")).toHaveValue("");
    expect(screen.getByText("Leave empty to keep the saved one.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
  });

  it("saves what was changed, without a password that was not typed", async () => {
    open();
    await server();
    await userEvent.type(screen.getByRole("textbox", { name: "Team name" }), " 2");
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(saveOutgoingMail).toHaveBeenCalled());
    const sent = vi.mocked(saveOutgoingMail).mock.calls[0][0];
    expect(sent.content.team_name).toBe("Blue Team 2");
    expect(sent.smtp).toEqual({ server: "smtp.corp.example", port: 587, tls: true, username: "robot@corp.example" });
  });

  it("asks for the password when the server changes, and sends it", async () => {
    open();
    await userEvent.type(await server(), ".other");
    expect(screen.getByText("Enter the password again to use another server or login.")).toBeInTheDocument();
    await userEvent.type(screen.getByLabelText("Password"), "pw-made-up");
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(vi.mocked(saveOutgoingMail).mock.calls[0][0].smtp.password).toBe("pw-made-up"));
  });

  it("sends a test with what is in the form and says where it went", async () => {
    open();
    await server();
    await userEvent.click(screen.getByRole("button", { name: "Send a test mail to me" }));
    expect(await screen.findByText("Sent to adm@corp.example.")).toBeInTheDocument();
    expect(vi.mocked(testOutgoingMail).mock.calls[0][0].sender).toBe("soc@corp.example");
  });

  it("says which step failed", async () => {
    vi.mocked(testOutgoingMail).mockResolvedValue({
      ok: false, step: "login", error: "The server refused the login.", recipient: "adm@corp.example",
    });
    open();
    await server();
    await userEvent.click(screen.getByRole("button", { name: "Send a test mail to me" }));
    expect(await screen.findByText("The server refused the login.")).toBeInTheDocument();
  });

  it("shows why a save was refused", async () => {
    vi.mocked(saveOutgoingMail).mockRejectedValue({ response: { data: { error: "Port: enter a port." } } });
    open();
    await userEvent.type(await screen.findByRole("textbox", { name: "Port" }), "x");
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByText("Port: enter a port.")).toBeInTheDocument();
  });

  it("drops the reason of a refused save when a test follows", async () => {
    vi.mocked(saveOutgoingMail).mockRejectedValue({ response: { data: { error: "Port: enter a port." } } });
    open();
    await userEvent.type(await screen.findByRole("textbox", { name: "Port" }), "x");
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByText("Port: enter a port.");
    await userEvent.click(screen.getByRole("button", { name: "Send a test mail to me" }));
    await screen.findByText("Sent to adm@corp.example.");
    expect(screen.queryByText("Port: enter a port.")).not.toBeInTheDocument();
  });

  it("warns that a login without STARTTLS travels in clear", async () => {
    open();
    await server();
    await userEvent.click(screen.getByRole("switch", { name: "STARTTLS" }));
    expect(screen.getByText("Without STARTTLS the password is sent in clear.")).toBeInTheDocument();
  });

  it("says when it cannot load", async () => {
    vi.mocked(fetchOutgoingMail).mockRejectedValue(new Error("down"));
    open();
    expect(await screen.findByText("Could not load the outgoing mail settings.")).toBeInTheDocument();
  });
});
