import * as React from "react";
import { Alert, Button, FormControlLabel, MenuItem, Stack, Switch, TextField, Typography } from "@mui/material";
import { useMutation, useQueryClient } from "@tanstack/react-query";

import { saveStorage, type StorageResult, type StorageSetup } from "@/features/settings/api";
import { InnerCard } from "@/features/settings/components/cards";
import { useReportUnsaved } from "@/features/settings/unsaved";

type Kind = StorageSetup["provider"];
type Refusal = { response?: { status?: number; data?: { error?: string; confirm?: string; buckets?: StorageResult[] } } };

const bucketLabel = (key: string) => {
  const words = key.replace(/_bucket$/, "").replace(/_/g, " ").replace(/^ai /, "AI ");
  return `${words[0].toUpperCase()}${words.slice(1)} bucket`;
};

const Text = (props: React.ComponentProps<typeof TextField>) => <TextField size="small" fullWidth {...props} />;

function toForm({ provider, s3, gcs, buckets }: StorageSetup) {
  return { provider, s3: { ...s3 }, gcs: { ...gcs }, buckets, secret_key: "", service_account_json: "" };
}
type Form = ReturnType<typeof toForm>;

function toBody(form: Form, locked: string[]) {
  const buckets = Object.fromEntries(Object.entries(form.buckets).filter(([key]) => !locked.includes(key)));
  if (form.provider === "gcs") {
    const key = form.service_account_json;
    return { provider: form.provider, gcs: { ...form.gcs, ...(key && { service_account_json: key }) }, buckets };
  }
  return { provider: form.provider, s3: { ...form.s3, ...(form.secret_key && { secret_key: form.secret_key }) }, buckets };
}

export function StorageForm({ saved }: { saved: StorageSetup }) {
  const qc = useQueryClient();
  const initial = React.useMemo(() => toForm(saved), [saved]);
  const [edited, setEdited] = React.useState<Form | null>(null); // null: nothing edited
  const form = edited ?? initial;
  const dirty = JSON.stringify(form) !== JSON.stringify(initial);
  useReportUnsaved("storage", dirty);

  const save = useMutation({
    mutationFn: (confirm: boolean) => saveStorage({ ...toBody(form, saved.locked), ...(confirm && { confirm }) }),
    onSuccess: (next) => {
      qc.setQueryData(["settings", "storage"], next);
      setEdited(null);
    },
  });
  const change = (next: Partial<Form>) => { setEdited({ ...form, ...next }); save.reset(); };
  const set = (kind: Kind, field: string, value: string | boolean) =>
    change({ [kind]: { ...form[kind], [field]: value } } as Partial<Form>);
  const field = <K extends Kind>(kind: K, name: keyof Form[K] & string, label: string, helperText?: string) => (
    <Text label={label} value={form[kind][name] as string} helperText={helperText} autoComplete="off"
      onChange={(e) => set(kind, name, e.target.value)} />
  );
  const flag = (name: "secure" | "public_secure", label: string) => (
    <FormControlLabel label={label}
      control={<Switch checked={form.s3[name]} onChange={(e) => set("s3", name, e.target.checked)} />} />
  );
  const keep = (has: boolean) => (has ? "Leave empty to keep the saved one." : undefined);

  const refused = save.error as Refusal | null;
  const confirm = refused?.response?.status === 409 ? refused.response.data?.confirm : undefined;
  const failed = refused?.response?.data?.buckets?.filter((row) => row.result !== "ok" && row.result !== "missing");

  return (
    <InnerCard sx={{ p: 2 }}>
      <Stack spacing={2} sx={{ alignItems: "flex-start" }}>
        <Typography variant="subtitle1" component="h3" sx={{ fontWeight: 800 }}>Change the storage</Typography>
        <Text select label="Provider" value={form.provider}
          onChange={(e) => change({ provider: e.target.value as Kind })}>
          <MenuItem value="s3">S3 compatible (RustFS, AWS)</MenuItem>
          <MenuItem value="gcs">Google Cloud Storage</MenuItem>
        </Text>
        {!saved.can_save_secrets && (
          <Alert severity="warning">Keys cannot be saved here: set SECRETS_MASTER_KEY or a Vault first.</Alert>
        )}

        {form.provider === "s3" ? (
          <>
            {field("s3", "endpoint", "Endpoint", "host:port, without https://")}
            {flag("secure", "Use TLS")}
            {field("s3", "region", "Region")}
            <Text select label="Sign-in" value={form.s3.credentials}
              onChange={(e) => set("s3", "credentials", e.target.value)}>
              <MenuItem value="keys">Stored access keys</MenuItem>
              <MenuItem value="platform">Platform identity (IAM role)</MenuItem>
            </Text>
            {form.s3.credentials === "keys" && (
              <>
                {field("s3", "access_key", "Access key")}
                <Text label="Secret key" type="password" autoComplete="new-password" value={form.secret_key}
                  onChange={(e) => change({ secret_key: e.target.value })} helperText={keep(saved.has_secret_key)} />
              </>
            )}
            {field("s3", "public_endpoint", "Address for signed links (optional)", "Only if the feeder reaches the store elsewhere.")}
            {form.s3.public_endpoint && flag("public_secure", "Use TLS for signed links")}
          </>
        ) : (
          <>
            {field("gcs", "project", "Project")}
            {field("gcs", "location", "Location for new buckets")}
            <Text select label="Sign-in" value={form.gcs.credentials}
              onChange={(e) => set("gcs", "credentials", e.target.value)}>
              <MenuItem value="adc">Platform identity (Workload Identity)</MenuItem>
              <MenuItem value="service_account">Service account key</MenuItem>
            </Text>
            {form.gcs.credentials === "service_account" && (
              <Text label="Service account key file" multiline minRows={3} maxRows={6} autoComplete="off"
                value={form.service_account_json} helperText={keep(saved.has_service_account_json)}
                onChange={(e) => change({ service_account_json: e.target.value })} />
            )}
            {field("gcs", "universe_domain", "Universe domain", "For a sovereign cloud such as s3nsapis.fr.")}
            {field("gcs", "signing_service_account_email", "Signing service account (optional)")}
          </>
        )}

        <Typography variant="subtitle2" component="h4">Buckets</Typography>
        {Object.entries(form.buckets).map(([key, name]) => (
          <Text key={key} label={bucketLabel(key)} value={name} disabled={saved.locked.includes(key)}
            helperText={saved.locked.includes(key) ? "Set by an environment variable." : undefined}
            onChange={(e) => change({ buckets: { ...form.buckets, [key]: e.target.value } })} />
        ))}

        {saved.bundle_host !== "rustfs:9000" && (
          <Alert severity="info">
            For model retraining, set this in deployment/.env and recreate ai_inference:{" "}
            <code>{`AI_BUNDLE_HOSTS=${saved.bundle_host}`}</code>
          </Alert>
        )}
        {confirm && (
          <Alert severity="warning" action={<Button color="inherit" onClick={() => save.mutate(true)}>Save anyway</Button>}>
            {confirm}
          </Alert>
        )}
        {save.isError && !confirm && (
          <Alert severity="error">
            {refused?.response?.data?.error ?? "The settings were not saved. Try again."}
            {failed?.map((row) => (
              <div key={row.purpose}>{`${row.purpose} (${row.name}): ${row.detail || "not tested"}`}</div>
            ))}
          </Alert>
        )}
        {save.isSuccess && <Alert severity="success">Saved. Every service uses it within a minute.</Alert>}
        <Button variant="contained" disabled={!dirty || save.isPending} onClick={() => save.mutate(false)}>
          {save.isPending ? "Testing and saving…" : "Save"}
        </Button>
      </Stack>
    </InnerCard>
  );
}
