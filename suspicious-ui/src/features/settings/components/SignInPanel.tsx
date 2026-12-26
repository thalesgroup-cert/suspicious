import * as React from "react";
import { Alert, Button, CircularProgress, FormControlLabel, Stack, Switch, TextField, Typography } from "@mui/material";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { fetchSignIn, saveSignIn, testSignIn, type SignIn, type SignInFields } from "@/features/settings/api";
import { InnerCard } from "@/features/settings/components/cards";
import { useReportUnsaved } from "@/features/settings/unsaved";

const QUERY_KEY = ["settings", "sign_in"];
const AGAIN = "Enter it again to use another server, account or certificate setting.";

const reason = (error: unknown) => (error as { response?: { data?: { error?: string } } } | null)?.response?.data?.error;

function toForm({ ldap: { has_password: _p, ...ldap }, oidc: { has_secret: _s, ...oidc } }: SignIn) {
  return { ldap: { ...ldap, bind_password: "" }, oidc: { ...oidc, client_secret: "" } };
}
type Form = ReturnType<typeof toForm>;

function toFields({ ldap: { bind_password, ...ldap }, oidc: { client_secret, ...oidc } }: Form): SignInFields {
  return {
    ldap: { ...ldap, ...(bind_password && { bind_password }) },
    oidc: { ...oidc, ...(client_secret && { client_secret }) },
  };
}

function Card({ title, children }: React.PropsWithChildren<{ title: string }>) {
  return (
    <InnerCard sx={{ p: 2 }}>
      <Stack spacing={2} sx={{ alignItems: "flex-start" }}>
        <Typography variant="subtitle1" component="h3" sx={{ fontWeight: 800 }}>{title}</Typography>
        {children}
      </Stack>
    </InnerCard>
  );
}

const Text = (props: React.ComponentProps<typeof TextField>) => <TextField size="small" fullWidth {...props} />;

function Certificate({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  return (
    <>
      <Text label="CA certificate (optional)" value={value} onChange={(e) => onChange(e.target.value)} multiline
        minRows={2} maxRows={6} helperText="PEM. Only for a server whose certificate your own authority signed." />
      <Button size="small" component="label" variant="outlined">
        Choose a certificate file
        <input hidden type="file" accept=".pem,.crt,.cer"
          onChange={(e) => { void e.target.files?.[0]?.text().then(onChange); e.target.value = ""; }} />
      </Button>
    </>
  );
}

function Result({ data, error, passed }: { data?: { ok: boolean; error: string }; error: unknown; passed: string }) {
  if (data) return <Alert severity={data.ok ? "success" : "error"}>{data.ok ? passed : data.error}</Alert>;
  if (error) return <Alert severity="error">{reason(error) ?? "The request failed. Try again."}</Alert>;
  return null;
}

function SignInForm({ saved }: { saved: SignIn }) {
  const qc = useQueryClient();
  const initial = React.useMemo(() => toForm(saved), [saved]);
  const [edited, setEdited] = React.useState<Form | null>(null); // null: nothing edited
  const [username, setUsername] = React.useState("");
  const form = edited ?? initial;
  const dirty = JSON.stringify(form) !== JSON.stringify(initial);
  useReportUnsaved("sign_in", dirty);

  const testLdap = useMutation({ mutationFn: () => testSignIn("ldap", toFields(form), username) });
  const testOidc = useMutation({ mutationFn: () => testSignIn("oidc", toFields(form)) });
  const save = useMutation({
    mutationFn: () => saveSignIn(toFields(form)),
    onSuccess: (next) => {
      qc.setQueryData(QUERY_KEY, next);
      setEdited(null);
    },
  });
  const reset = () => { testLdap.reset(); testOidc.reset(); save.reset(); };
  const change = (next: Form) => { setEdited(next); reset(); };
  const ldap = <K extends keyof Form["ldap"]>(key: K, value: Form["ldap"][K]) =>
    change({ ...form, ldap: { ...form.ldap, [key]: value } });
  const oidc = <K extends keyof Form["oidc"]>(key: K, value: Form["oidc"][K]) =>
    change({ ...form, oidc: { ...form.oidc, [key]: value } });
  const busy = save.isPending || testLdap.isPending || testOidc.isPending;

  const ldapMoved = (["server_uri", "bind_dn", "verify_ssl", "ca_certificate"] as const)
    .some((k) => form.ldap[k] !== initial.ldap[k]);
  const oidcMoved = (["server_url", "client_id", "ca_certificate"] as const)
    .some((k) => form.oidc[k] !== initial.oidc[k]);
  const secretHelp = (moved: boolean, typed: string, has: boolean) =>
    moved && has && !typed ? AGAIN : has ? "Leave empty to keep the saved one." : undefined;

  return (
    <Stack spacing={2}>
      <Alert severity="info">
        Changes apply at the next sign-in. Local accounts keep working if the directory or the provider is wrong.
      </Alert>
      <Card title="LDAP directory">
        <Text label="Directory server" value={form.ldap.server_uri} onChange={(e) => ldap("server_uri", e.target.value)}
          helperText="ldaps://host. Leave empty to turn LDAP sign-in off." />
        <Text label="Bind account" value={form.ldap.bind_dn} autoComplete="off"
          onChange={(e) => ldap("bind_dn", e.target.value)} helperText="Empty for an anonymous bind." />
        <Text label="Bind password" type="password" autoComplete="new-password" value={form.ldap.bind_password}
          onChange={(e) => ldap("bind_password", e.target.value)}
          helperText={secretHelp(ldapMoved, form.ldap.bind_password, saved.ldap.has_password)} />
        <Text label="Search base" value={form.ldap.base_dn} onChange={(e) => ldap("base_dn", e.target.value)} />
        <Text label="User filter" value={form.ldap.filter} onChange={(e) => ldap("filter", e.target.value)}
          helperText="%(user)s is the username typed at sign-in." />
        <FormControlLabel label="Check the server's certificate"
          control={<Switch checked={form.ldap.verify_ssl} onChange={(e) => ldap("verify_ssl", e.target.checked)} />} />
        {(!form.ldap.verify_ssl || form.ldap.server_uri.startsWith("ldap://")) && (
          <Alert severity="warning">
            Without an ldaps:// address and a checked certificate, anyone on the network path could read the passwords.
          </Alert>
        )}
        <Certificate value={form.ldap.ca_certificate} onChange={(v) => ldap("ca_certificate", v)} />
        <Text label="Username to look up (optional)" value={username} autoComplete="off"
          onChange={(e) => { setUsername(e.target.value); testLdap.reset(); }} />
        <Result data={testLdap.data} error={testLdap.error} passed="The directory answered." />
        <Button variant="outlined" disabled={!form.ldap.server_uri.trim() || busy}
          onClick={() => { save.reset(); testLdap.mutate(); }}>Test directory</Button>
      </Card>
      <Card title="Single sign-on (OIDC)">
        <Text label="Provider address" value={form.oidc.server_url} onChange={(e) => oidc("server_url", e.target.value)}
          helperText="The address before /.well-known/openid-configuration. Leave empty to turn SSO off." />
        {form.oidc.server_url.startsWith("http://") && (
          <Alert severity="warning">Without https:// the client secret would cross the network in clear.</Alert>
        )}
        <Text label="Client ID" value={form.oidc.client_id} autoComplete="off"
          onChange={(e) => oidc("client_id", e.target.value)} />
        <Text label="Client secret" type="password" autoComplete="new-password" value={form.oidc.client_secret}
          onChange={(e) => oidc("client_secret", e.target.value)}
          helperText={secretHelp(oidcMoved, form.oidc.client_secret, saved.oidc.has_secret)} />
        <Text label="Scopes" value={form.oidc.scopes} onChange={(e) => oidc("scopes", e.target.value)} />
        <Text label="Redirect URI (optional)" value={form.oidc.redirect_uri}
          onChange={(e) => oidc("redirect_uri", e.target.value)} helperText="Only if the one below is wrong." />
        <Typography variant="body2" color="text.secondary">Register this redirect URI at your provider:</Typography>
        <Typography variant="body2" sx={{ fontFamily: "monospace", wordBreak: "break-all" }}>
          {saved.redirect_uri}
        </Typography>
        <Certificate value={form.oidc.ca_certificate} onChange={(v) => oidc("ca_certificate", v)} />
        <Result data={testOidc.data} error={testOidc.error}
          passed="The provider answered and did not refuse the client. A real sign-in is the full check." />
        <Button variant="outlined" disabled={!form.oidc.server_url.trim() || busy}
          onClick={() => { save.reset(); testOidc.mutate(); }}>Test provider</Button>
      </Card>
      {save.error && <Alert severity="error">{reason(save.error) ?? "The request failed. Try again."}</Alert>}
      {save.isSuccess && <Alert severity="success">Saved.</Alert>}
      <Button variant="contained" disabled={!dirty || busy} sx={{ alignSelf: "flex-start" }}
        onClick={() => { reset(); save.mutate(); }}>Save</Button>
    </Stack>
  );
}

export function SignInPanel() {
  const query = useQuery({ queryKey: QUERY_KEY, queryFn: fetchSignIn, retry: false });

  if (query.isPending) return <CircularProgress aria-label="Loading sign-in settings" />;
  if (!query.data) {
    return <Alert severity="error">{reason(query.error) ?? "Could not load the sign-in settings."}</Alert>;
  }
  return <SignInForm saved={query.data} />;
}
