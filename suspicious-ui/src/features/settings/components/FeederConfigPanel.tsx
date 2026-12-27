import * as React from "react";
import {
  Alert, Button, CircularProgress, Dialog, DialogActions, DialogContent, DialogTitle, MenuItem, Stack, Switch,
  TextField, Typography,
} from "@mui/material";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import {
  deleteMailbox, fetchFeederOptions, fetchMailboxes, resetFeederOption, saveFeederOption, saveMailbox, testMailbox,
  type FeederHealth, type Mailbox, type MailboxFields,
} from "@/features/settings/api";
import { OptionRow, type OptionStore } from "@/features/settings/components/OptionRow";
import { InnerCard } from "@/features/settings/components/cards";
import { ConfirmDialog } from "@/features/settings/components/ConfirmDialog";
import { relativeTime } from "@/features/settings/connectorConfig";
import { useDirtyOptions, useReportUnsaved } from "@/features/settings/unsaved";
import { useFeederHealth } from "@/features/settings/useFeederHealth";

const BOXES_KEY = ["settings", "mailboxes"];
const OPTIONS: OptionStore = {
  queryKey: ["settings", "feeder_options"],
  save: (key, value) => saveFeederOption(key, value),
  reset: (key) => resetFeederOption(key),
};

const reason = (error: unknown) => (error as { response?: { data?: { error?: string } } } | null)?.response?.data?.error;

function lastCheck(health: FeederHealth | undefined, box: Mailbox): string {
  if (!box.enabled) return "Not read.";
  const imap = health?.online ? health.checks?.imap : undefined;
  const failed = imap?.errors?.[box.name];
  // the feeder reports an exception's class name, never its text
  if (failed === "MailboxConnectionError") return "Last check: could not connect to the mailbox. Test it to see why.";
  if (failed) return "Last check: failed. See the email feeder's logs.";
  const ok = imap?.last_ok?.[box.name];
  if (!ok || !health?.checked_at) return "Last check: none yet";
  // the server's clock on both sides, so a skewed browser clock does not age the check
  return `Last check: OK, ${relativeTime(new Date(ok * 1000).toISOString(), new Date(health.checked_at * 1000))}`;
}

const EMPTY = {
  name: "", host: "", port: "993", encryption: "tls" as Mailbox["encryption"], login: "", password: "",
  folder: "INBOX", ca_cert: "", client_cert: "", client_key: "",
};

function MailboxForm({ box, onClose, onDirty }: { box: Mailbox | null; onClose(): void; onDirty(dirty: boolean): void }) {
  const qc = useQueryClient();
  const initial = React.useMemo(
    () => (box ? { ...EMPTY, ...box, port: String(box.port), password: "", client_key: "" } : EMPTY),
    [box],
  );
  const [form, setForm] = React.useState(initial);
  const test = useMutation({ mutationFn: (fields: MailboxFields & { id?: number }) => testMailbox(fields) });
  const save = useMutation({
    mutationFn: (fields: MailboxFields) => saveMailbox(box?.id ?? null, fields),
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: BOXES_KEY });
      onClose();
    },
  });
  const dirty = JSON.stringify(form) !== JSON.stringify(initial);
  React.useEffect(() => {
    onDirty(dirty);
    return () => onDirty(false);
  }, [onDirty, dirty]);

  const set = (key: keyof typeof EMPTY, value: string) => {
    setForm((f) => ({ ...f, [key]: value }));
    test.reset();
    save.reset();
  };
  const moved = !!box && (form.host !== box.host || Number(form.port) !== box.port || form.encryption !== box.encryption);
  const needsPassword = (!box || moved) && !form.password;
  const incomplete = !form.name.trim() || !form.host.trim() || !form.login.trim() || needsPassword;

  const fields = (): MailboxFields => ({
    name: form.name, host: form.host.trim(), port: Number(form.port), encryption: form.encryption, login: form.login,
    folder: form.folder.trim() || "INBOX", ca_cert: form.ca_cert, client_cert: form.client_cert,
    ...(form.password && { password: form.password }),
    // an emptied certificate takes its stored key with it
    ...(form.client_key ? { client_key: form.client_key } : box?.has_client_key && !form.client_cert && { client_key: "" }),
  });

  const text = (key: keyof typeof EMPTY, label: string, extra: Partial<React.ComponentProps<typeof TextField>> = {}) => (
    <TextField size="small" fullWidth label={label} value={form[key]} onChange={(e) => set(key, e.target.value)} {...extra} />
  );
  const pem = { multiline: true, minRows: 2, maxRows: 6 };
  const failed = save.error ?? test.error;

  return (
    <Dialog open fullWidth maxWidth="sm" onClose={onClose}>
      <DialogTitle>{box ? `Edit ${box.name}` : "Add mailbox"}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ pt: 1 }}>
          {text("name", "Name")}
          {text("host", "Server")}
          <Stack direction="row" spacing={1}>
            {text("port", "Port")}
            <TextField
              select
              size="small"
              fullWidth
              label="Encryption"
              value={form.encryption}
              onChange={(e) => set("encryption", e.target.value)}
            >
              <MenuItem value="tls">TLS</MenuItem>
              <MenuItem value="none">None</MenuItem>
            </TextField>
          </Stack>
          {form.encryption === "none" && (
            <Alert severity="warning">Without encryption the password is sent in clear.</Alert>
          )}
          {text("login", "Login", { autoComplete: "off" })}
          {text("password", "Password", {
            type: "password",
            autoComplete: "new-password",
            helperText: moved && !form.password
              ? "Enter the password again to change the server."
              : box?.has_password ? "Leave empty to keep the saved one." : undefined,
          })}
          {text("folder", "Folder")}
          {form.encryption === "tls" && (
            <>
              {text("ca_cert", "CA certificate (PEM)", { ...pem, helperText: "Only for a private certificate authority." })}
              {text("client_cert", "Client certificate (PEM)", pem)}
              {text("client_key", "Client key (PEM)", {
                ...pem,
                helperText: box?.has_client_key ? "Leave empty to keep the saved one." : undefined,
              })}
            </>
          )}
          {test.data && (
            <Alert severity={test.data.ok ? "success" : "error"}>
              {test.data.ok ? "The mailbox answers." : test.data.error}
            </Alert>
          )}
          {failed && <Alert severity="error">{reason(failed) ?? "The request failed. Try again."}</Alert>}
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>Cancel</Button>
        <Button
          variant="outlined"
          disabled={incomplete || test.isPending}
          onClick={() => test.mutate({ ...fields(), ...(box && { id: box.id }) })}
        >
          Test
        </Button>
        <Button variant="contained" disabled={incomplete || save.isPending} onClick={() => save.mutate(fields())}>
          Save
        </Button>
      </DialogActions>
    </Dialog>
  );
}

function Mailboxes({ onDirty }: { onDirty(dirty: boolean): void }) {
  const qc = useQueryClient();
  const query = useQuery({ queryKey: BOXES_KEY, queryFn: fetchMailboxes, retry: false });
  const health = useFeederHealth().data;
  // With none saved here, a mailbox the feeder reads can only come from its own file.
  const fromFile = !!health?.online && !!health.checks?.imap?.configured;
  const [editing, setEditing] = React.useState<Mailbox | "new" | null>(null);
  const [deleting, setDeleting] = React.useState<Mailbox | null>(null);
  const refresh = () => qc.invalidateQueries({ queryKey: BOXES_KEY });
  const toggle = useMutation({
    mutationFn: ({ id, enabled }: { id: number; enabled: boolean }) => saveMailbox(id, { enabled }),
    onSuccess: refresh,
  });
  const remove = useMutation({ mutationFn: (id: number) => deleteMailbox(id), onSuccess: refresh });
  const failed = toggle.error ?? remove.error;

  return (
    <InnerCard sx={{ p: 2 }}>
      <Stack spacing={1.5}>
        <div>
          <Typography variant="subtitle1" component="h3" sx={{ fontWeight: 800 }}>Mailboxes</Typography>
          <Typography variant="body2" color="text.secondary">
            Where reported mail is collected. Changes reach the feeder within a minute.
          </Typography>
        </div>
        {query.isPending && <CircularProgress aria-label="Loading mailboxes" />}
        {query.isError && <Alert severity="error">{reason(query.error) ?? "Could not load the mailboxes."}</Alert>}
        {query.data?.length === 0 && (fromFile ? (
          <Alert severity="warning">
            The feeder is reading mailboxes from its own config.json. Adding one here replaces all of them, and the
            options below apply only from then on.
          </Alert>
        ) : (
          <Alert severity="info">No mailbox yet: no mail is being collected.</Alert>
        ))}
        {query.data?.map((box) => (
          <Stack
            key={box.id}
            role="group"
            aria-label={`Mailbox ${box.name}`}
            direction="row"
            spacing={1}
            useFlexGap
            sx={{ alignItems: "center", flexWrap: "wrap", borderTop: 1, borderColor: "divider", pt: 1.5 }}
          >
            <Stack sx={{ flex: "1 1 220px", minWidth: 0, overflowWrap: "anywhere" }}>
              <Typography variant="body2" sx={{ fontWeight: 700 }}>{box.name}</Typography>
              <Typography variant="body2" color="text.secondary">{`${box.host}:${box.port}, folder ${box.folder}`}</Typography>
              <Typography variant="caption" color="text.secondary">{lastCheck(health, box)}</Typography>
            </Stack>
            <Switch
              checked={box.enabled}
              disabled={toggle.isPending}
              onChange={(e) => toggle.mutate({ id: box.id, enabled: e.target.checked })}
              slotProps={{ input: { "aria-label": `Read ${box.name}` } }}
            />
            <Button size="small" onClick={() => setEditing(box)} aria-label={`Edit ${box.name}`}>Edit</Button>
            <Button size="small" color="error" onClick={() => setDeleting(box)} aria-label={`Delete ${box.name}`}>
              Delete
            </Button>
          </Stack>
        ))}
        {failed && <Alert severity="error">{reason(failed) ?? "The request failed. Try again."}</Alert>}
        <Button variant="outlined" size="small" sx={{ alignSelf: "flex-start" }} onClick={() => setEditing("new")}>
          Add mailbox
        </Button>
      </Stack>
      {editing && <MailboxForm box={editing === "new" ? null : editing} onClose={() => setEditing(null)} onDirty={onDirty} />}
      <ConfirmDialog
        open={deleting !== null}
        title={`Delete the mailbox ${deleting?.name ?? ""}?`}
        body="Its saved password is removed. Mail already collected is kept."
        confirmLabel="Delete"
        destructive
        onConfirm={() => {
          if (deleting) remove.mutate(deleting.id);
          setDeleting(null);
        }}
        onCancel={() => setDeleting(null)}
      />
    </InnerCard>
  );
}

function Options({ onDirty }: { onDirty(key: string, dirty: boolean): void }) {
  const query = useQuery({ queryKey: OPTIONS.queryKey, queryFn: fetchFeederOptions, retry: false });

  if (query.isPending) return <CircularProgress aria-label="Loading feeder options" />;
  if (!query.data) return <Alert severity="error">Could not load the feeder options.</Alert>;
  return (
    <InnerCard sx={{ p: 2 }}>
      <Typography variant="subtitle1" component="h3" sx={{ fontWeight: 800 }}>Options</Typography>
      {query.data.map((o) => <OptionRow key={o.key} option={o} onDirty={onDirty} store={OPTIONS} />)}
    </InnerCard>
  );
}

export function FeederConfigPanel() {
  const [formDirty, setFormDirty] = React.useState(false);
  const [optionsDirty, onDirty] = useDirtyOptions();
  // one report for the section: two would clear each other's
  useReportUnsaved("email_feeder", formDirty || optionsDirty);
  return (
    <>
      <Mailboxes onDirty={setFormDirty} />
      <Options onDirty={onDirty} />
    </>
  );
}
