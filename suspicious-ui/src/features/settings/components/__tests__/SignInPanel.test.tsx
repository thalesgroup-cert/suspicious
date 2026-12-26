import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { renderWithProviders } from "@/test/utils";

vi.mock("@/features/settings/api", () => ({ fetchSignIn: vi.fn(), saveSignIn: vi.fn(), testSignIn: vi.fn() }));

import { fetchSignIn, saveSignIn, testSignIn, type SignIn } from "@/features/settings/api";
import { SignInPanel } from "@/features/settings/components/SignInPanel";

const SAVED: SignIn = {
  ldap: { server_uri: "ldaps://dir.example", bind_dn: "cn=robot", base_dn: "o=x", filter: "(uid=%(user)s)",
          verify_ssl: true, ca_certificate: "", has_password: true },
  oidc: { server_url: "", client_id: "", scopes: "openid email profile", redirect_uri: "", ca_certificate: "",
          has_secret: false },
  redirect_uri: "https://s.example/api/oidc/callback/",
};
const open = () => renderWithProviders(<SignInPanel />);
const server = () => screen.findByRole("textbox", { name: "Directory server" });

describe("Sign-in settings", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(fetchSignIn).mockResolvedValue(SAVED);
    vi.mocked(saveSignIn).mockResolvedValue(SAVED);
    vi.mocked(testSignIn).mockResolvedValue({ ok: true, step: "", error: "" });
  });

  it("shows what is saved, no secret, and the redirect URI to register", async () => {
    open();
    expect(await server()).toHaveValue("ldaps://dir.example");
    expect(screen.getByLabelText("Bind password")).toHaveValue("");
    expect(screen.getByText("https://s.example/api/oidc/callback/")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
  });

  it("saves what the form holds, without a secret that was not typed", async () => {
    open();
    await server();
    await userEvent.type(screen.getByRole("textbox", { name: "Search base" }), ",c=fr");
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(saveSignIn).toHaveBeenCalled());
    const sent = vi.mocked(saveSignIn).mock.calls[0][0];
    expect(sent.ldap.base_dn).toBe("o=x,c=fr");
    expect(sent.ldap).not.toHaveProperty("bind_password");
    expect(sent.oidc).not.toHaveProperty("client_secret");
  });

  it("asks for the password again when the server changes", async () => {
    open();
    await userEvent.type(await server(), ".other");
    expect(screen.getByText("Enter it again to use another server, account or certificate setting.")).toBeInTheDocument();
  });

  it("tests the directory with the username given", async () => {
    open();
    await server();
    await userEvent.type(screen.getByRole("textbox", { name: "Username to look up (optional)" }), "jo");
    await userEvent.click(screen.getByRole("button", { name: "Test directory" }));
    await waitFor(() => expect(testSignIn).toHaveBeenCalledWith("ldap", expect.anything(), "jo"));
    expect(await screen.findByText("The directory answered.")).toBeInTheDocument();
  });

  it("names why a provider test failed", async () => {
    vi.mocked(testSignIn).mockResolvedValue({ ok: false, step: "secret", error: "The provider refused the client." });
    open();
    await server();
    await userEvent.type(screen.getByRole("textbox", { name: "Provider address" }), "https://idp.example");
    await userEvent.click(screen.getByRole("button", { name: "Test provider" }));
    expect(await screen.findByText("The provider refused the client.")).toBeInTheDocument();
  });

  it("warns about a provider without https", async () => {
    open();
    await server();
    await userEvent.type(screen.getByRole("textbox", { name: "Provider address" }), "http://idp.example");
    expect(screen.getByText(/the client secret would cross the network in clear/)).toBeInTheDocument();
  });

  it("warns when the certificate is not checked", async () => {
    open();
    await server();
    await userEvent.click(screen.getByRole("switch", { name: "Check the server's certificate" }));
    expect(screen.getByText(/anyone on the network path could read the passwords/)).toBeInTheDocument();
  });
});
