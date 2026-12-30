import * as React from "react";
import { Alert, Button, MenuItem, Stack, Switch, TextField, Typography } from "@mui/material";
import { useMutation, useQueryClient } from "@tanstack/react-query";

import type { AnalysisOption } from "@/features/settings/api";
import { ConfirmDialog } from "@/features/settings/components/ConfirmDialog";
import { fmtDateTime } from "@/shared/lib/scoreUtils";

const HOUR_LABELS = { url: "URL", domain: "Domain", ip: "IP", hash: "Hash" };

/** What a field holds while it is edited: a switch state, a text, or one text per data type. */
type Draft = boolean | string | Record<string, string>;

function toDraft(option: AnalysisOption, value: unknown): Draft {
  if (option.kind === "bool") return value === true;
  if (option.kind === "hours") {
    const hours = (value ?? {}) as Record<string, unknown>;
    return Object.fromEntries(Object.keys(HOUR_LABELS).map((t) => [t, String(hours[t] ?? 0)]));
  }
  if (Array.isArray(value)) return value.join(option.kind === "list" ? "\n" : ", ");
  return String(value ?? "");
}

/** Text that is not a number is sent as typed, so the server's message is the one shown. */
const toNumber = (text: string) => (text.trim() === "" || Number.isNaN(Number(text)) ? text : Number(text));

const entries = (text: string, separator: string) => text.split(separator).map((v) => v.trim()).filter(Boolean);

function fromDraft(option: AnalysisOption, draft: Draft): unknown {
  if (typeof draft === "boolean") return draft;
  if (typeof draft === "object") return Object.fromEntries(Object.entries(draft).map(([t, v]) => [t, toNumber(v)]));
  if (option.kind === "int" || option.kind === "number") return toNumber(draft);
  if (option.kind === "list") return entries(draft, "\n");
  if (option.kind === "numbers") return entries(draft, ",").map(toNumber);
  return draft;
}

function describe(option: AnalysisOption, value: unknown): string {
  if (option.kind === "bool") return value === true ? "on" : "off";
  if (option.kind === "hours") {
    const hours = (value ?? {}) as Record<string, unknown>;
    return Object.entries(HOUR_LABELS).map(([t, label]) => `${label} ${hours[t] ?? 0}`).join(", ");
  }
  if (Array.isArray(value)) return value.length ? value.join(", ") : "empty";
  return String(value);
}

function attribution({ changed, last_change: change }: AnalysisOption): string | null {
  if (!change) return changed ? "Set outside this page" : null;
  return `${change.reset ? "Reset" : "Changed"} by ${change.user ?? "a deleted user"}, ${fmtDateTime(change.at)}`;
}

/** Where one page's options are cached and saved. */
export type OptionStore = {
  queryKey: readonly string[];
  save(key: string, value: unknown): Promise<AnalysisOption>;
  reset(key: string): Promise<AnalysisOption>;
};

export function OptionRow({ option, onDirty, store }: {
  option: AnalysisOption;
  onDirty(key: string, dirty: boolean): void;
  store: OptionStore;
}) {
  const qc = useQueryClient();
  const [draft, setDraft] = React.useState<Draft | null>(null); // null: nothing edited
  const [confirming, setConfirming] = React.useState<"save" | "reset" | null>(null);
  const saved = toDraft(option, option.value);
  const shown = draft ?? saved;
  const dirty = draft !== null && JSON.stringify(draft) !== JSON.stringify(saved);

  React.useEffect(() => onDirty(option.key, dirty), [onDirty, option.key, dirty]);

  const done = (next: AnalysisOption) => {
    qc.setQueryData<AnalysisOption[]>(store.queryKey, (all) => all?.map((o) => (o.key === next.key ? next : o)));
    setDraft(null);
  };
  const save = useMutation({
    mutationFn: (value: unknown) => store.save(option.key, value),
    onSuccess: done,
  });
  const reset = useMutation({ mutationFn: () => store.reset(option.key), onSuccess: done });
  const busy = save.isPending || reset.isPending;
  const failed = save.error ?? reset.error;
  const reason = (failed as { response?: { data?: { error?: string } } } | null)?.response?.data?.error;

  const edit = (next: Draft) => {
    setDraft(next);
    save.reset();
    reset.reset();
  };
  const submit = () => {
    const value = fromDraft(option, shown);
    if (option.confirm.includes(value as string)) setConfirming("save");
    else save.mutate(value);
  };
  // A reset can turn a confirmed value back on, when the settings file holds it.
  const resetToDefault = () => {
    if (option.confirm.includes(option.default as string)) setConfirming("reset");
    else reset.mutate();
  };

  let field: React.ReactNode;
  if (option.kind === "bool") {
    field = (
      <Switch
        checked={shown === true}
        disabled={busy}
        onChange={(e) => edit(e.target.checked)}
        slotProps={{ input: { "aria-label": option.label } }}
      />
    );
  } else if (option.kind === "hours") {
    const hours = shown as Record<string, string>;
    field = (
      <Stack direction="row" spacing={1} useFlexGap sx={{ flexWrap: "wrap" }}>
        {Object.entries(HOUR_LABELS).map(([type, label]) => (
          <TextField
            key={type}
            size="small"
            label={label}
            value={hours[type]}
            disabled={busy}
            onChange={(e) => edit({ ...hours, [type]: e.target.value })}
            slotProps={{ htmlInput: { inputMode: "numeric", "aria-label": `${option.label}: ${label}` } }}
            sx={{ width: 100 }}
          />
        ))}
      </Stack>
    );
  } else if (option.kind === "choice") {
    field = (
      <TextField
        select
        disabled={busy}
        size="small"
        value={shown}
        onChange={(e) => edit(e.target.value)}
        slotProps={{ select: { SelectDisplayProps: { "aria-label": option.label } } }}
        sx={{ minWidth: 160 }}
      >
        {option.choices.map((c) => <MenuItem key={c} value={c}>{c}</MenuItem>)}
      </TextField>
    );
  } else {
    const list = option.kind === "list";
    field = (
      <TextField
        size="small"
        fullWidth={list}
        disabled={busy}
        multiline={list}
        minRows={list ? 2 : undefined}
        maxRows={list ? 8 : undefined}
        value={shown}
        onChange={(e) => edit(e.target.value)}
        placeholder={list ? "One per line" : undefined}
        slotProps={{ htmlInput: { "aria-label": option.label } }}
      />
    );
  }

  const who = attribution(option);
  return (
    <Stack spacing={1} sx={{ py: 1.5 }}>
      <div>
        <Typography variant="body2" sx={{ fontWeight: 700 }}>{option.label}</Typography>
        <Typography variant="body2" color="text.secondary">{option.help}</Typography>
      </div>
      <Stack direction="row" spacing={1} useFlexGap sx={{ alignItems: "flex-start", flexWrap: "wrap" }}>
        <Stack sx={{ flex: option.kind === "list" ? "1 1 280px" : "0 1 auto" }}>{field}</Stack>
        <Button variant="outlined" size="small" disabled={!dirty || busy} onClick={submit} aria-label={`Save ${option.label}`}>
          Save
        </Button>
        <Button
          size="small"
          disabled={!option.changed || busy}
          onClick={resetToDefault}
          aria-label={`Reset ${option.label} to default`}
        >
          Reset
        </Button>
      </Stack>
      <Typography variant="caption" color="text.secondary">
        Default: {describe(option, option.default)}
      </Typography>
      {who && <Typography variant="caption" color="text.secondary">{who}</Typography>}
      {failed && <Alert severity="error">{reason ?? "Could not save. Try again."}</Alert>}
      <ConfirmDialog
        open={confirming !== null}
        title={`Set "${option.label}" to ${String(confirming === "reset" ? option.default : shown)}?`}
        body="This can change the verdicts of closed cases."
        confirmLabel={confirming === "reset" ? "Reset" : "Save"}
        onConfirm={() => {
          if (confirming === "reset") reset.mutate();
          else save.mutate(fromDraft(option, shown));
          setConfirming(null);
        }}
        onCancel={() => setConfirming(null)}
      />
    </Stack>
  );
}
