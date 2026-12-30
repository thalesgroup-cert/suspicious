import * as React from "react";
import {
  Alert, Box, Button, Checkbox, Chip, CircularProgress, FormControlLabel, IconButton, Stack, Switch, TextField, ToggleButton,
  ToggleButtonGroup, Typography,
} from "@mui/material";
import { DeleteOutlined } from "@mui/icons-material";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import {
  WATCH_FIELDS, createWatchRule, deleteWatchRule, listWatchRules, testWatchRule, updateWatchRule,
  type WatchCondition, type WatchField, type WatchRule, type WatchRuleInput, type WatchRuleTry,
} from "@/features/settings/api";
import { ConfirmDialog } from "@/features/settings/components/ConfirmDialog";
import { EmptyList } from "@/features/settings/components/cards";
import { fmtDate } from "@/shared/lib/scoreUtils";

const KEY = ["settings", "watch-rules"];
const MAX_CONDITIONS = 10;
const BLANK: WatchCondition = { pattern: "", is_regex: false, fields: [] };

const shown = (c: WatchCondition) => (c.is_regex ? `/${c.pattern}/` : c.pattern);
const where = (fields: WatchField[]) => (fields.length ? fields.join(", ") : "everywhere");

function problem(err: unknown, fallback = "Could not save the rule."): string {
  const data = (err as { response?: { data?: Record<string, unknown> } })?.response?.data;
  const first = data && Object.values(data)[0];
  return String(Array.isArray(first) ? first[0] : first ?? fallback);
}

/** One pattern with its own "regular expression" box and fields. `label` names the controls of the extra ones. */
function ConditionInputs({ value, onChange, label, onRemove, lead }: {
  value: WatchCondition; onChange: (v: WatchCondition) => void; label?: string; onRemove?: () => void; lead?: React.ReactNode;
}) {
  const toggle = (f: WatchField) =>
    onChange({ ...value, fields: value.fields.includes(f) ? value.fields.filter((x) => x !== f) : [...value.fields, f] });
  return (
    <Stack spacing={1}>
      <Stack direction={{ xs: "column", sm: "row" }} spacing={1.25}>
        {lead}
        <TextField
          label={label ? `${label} pattern` : "Pattern"} size="small" fullWidth value={value.pattern}
          onChange={(e) => onChange({ ...value, pattern: e.target.value })}
          slotProps={{ htmlInput: { style: { fontFamily: "monospace" } } }}
        />
        {onRemove ? (
          <IconButton size="small" title="Remove" aria-label={`Remove ${label?.toLowerCase()}`} onClick={onRemove}>
            <DeleteOutlined sx={{ fontSize: 16 }} />
          </IconButton>
        ) : null}
      </Stack>
      <Stack direction="row" useFlexGap spacing={1} sx={{ flexWrap: "wrap", alignItems: "center" }}>
        <FormControlLabel
          control={<Checkbox size="small" checked={value.is_regex} onChange={(e) => onChange({ ...value, is_regex: e.target.checked })} />}
          label="Regular expression"
        />
        <Typography variant="caption" color="text.secondary">Look in (none selected: everywhere):</Typography>
        {WATCH_FIELDS.map((f) => (
          <Chip
            key={f} size="small" label={f} clickable
            color={value.fields.includes(f) ? "primary" : "default"}
            variant={value.fields.includes(f) ? "filled" : "outlined"}
            aria-pressed={value.fields.includes(f)}
            aria-label={label ? `${label} ${f}` : undefined}
            onClick={() => toggle(f)}
          />
        ))}
      </Stack>
    </Stack>
  );
}

export function WatchRulesPanel() {
  const qc = useQueryClient();
  const [name, setName] = React.useState("");
  const [first, setFirst] = React.useState(BLANK);
  const [more, setMore] = React.useState<WatchCondition[]>([]);
  const [join, setJoin] = React.useState<"all" | "any">("all");
  const [caseNumber, setCaseNumber] = React.useState("");
  // The rule stays after the dialog closes, so its name does not blank out during the fade.
  const [deleting, setDeleting] = React.useState<WatchRule | null>(null);
  const [asking, setAsking] = React.useState(false);

  const written = { ...first, ...(more.length ? { conditions: { join, more } } : {}) };
  const complete = [first, ...more].every((c) => c.pattern.trim());
  const caseId = /^[1-9]\d*$/.test(caseNumber.trim()) ? Number(caseNumber.trim()) : null;

  const rules = useQuery<WatchRule[]>({ queryKey: KEY, queryFn: listWatchRules, retry: false });
  const refresh = () => qc.invalidateQueries({ queryKey: KEY });

  const create = useMutation({
    mutationFn: (input: WatchRuleInput) => createWatchRule(input),
    onSuccess: () => { setName(""); setFirst(BLANK); setMore([]); setJoin("all"); trial.reset(); return refresh(); },
  });
  const trial = useMutation({ mutationFn: (input: WatchRuleTry) => testWatchRule(input) });
  // a refusal and an answer are about what was sent: an edit hides them
  const refused = create.isError && JSON.stringify({ name: name.trim(), ...written }) === JSON.stringify(create.variables);
  const current = JSON.stringify({ ...written, case_id: caseId }) === JSON.stringify(trial.variables);
  const toggle = useMutation({
    mutationFn: (r: WatchRule) => updateWatchRule(r.id, { enabled: !r.enabled }),
    onSuccess: refresh,
  });
  const remove = useMutation({ mutationFn: (r: WatchRule) => deleteWatchRule(r.id), onSuccess: refresh });

  return (
    <Stack spacing={2}>
      <Typography variant="body2" color="text.secondary">
        A case that contains one of these patterns is marked on the case and, when the Pattern watch connector has
        recipients, mailed to them once. It never changes the verdict. Matching is not case-sensitive.
      </Typography>

      <Stack
        component="form"
        spacing={1.25}
        onSubmit={(e) => { e.preventDefault(); create.mutate({ name: name.trim(), ...written }); }}
        aria-label="Add a watch rule"
      >
        <ConditionInputs
          value={first} onChange={setFirst}
          lead={<TextField label="Name" size="small" value={name} onChange={(e) => setName(e.target.value)} sx={{ minWidth: 200 }} />}
        />
        {more.map((c, i) => (
          <ConditionInputs
            key={i} label={`Condition ${i + 2}`} value={c}
            onChange={(v) => setMore((cur) => cur.map((x, j) => (j === i ? v : x)))}
            onRemove={() => setMore((cur) => cur.filter((_, j) => j !== i))}
          />
        ))}
        <Stack direction="row" useFlexGap spacing={1.25} sx={{ flexWrap: "wrap", alignItems: "center" }}>
          <Button size="small" disabled={more.length >= MAX_CONDITIONS - 1} onClick={() => setMore((cur) => [...cur, BLANK])} sx={{ textTransform: "none" }}>
            Add condition
          </Button>
          {more.length ? (
            <ToggleButtonGroup size="small" exclusive value={join} onChange={(_, v) => v && setJoin(v)} aria-label="Conditions needed">
              <ToggleButton value="all" sx={{ textTransform: "none", py: 0.25 }}>all conditions</ToggleButton>
              <ToggleButton value="any" sx={{ textTransform: "none", py: 0.25 }}>any condition</ToggleButton>
            </ToggleButtonGroup>
          ) : null}
          <Box sx={{ flex: 1 }} />
          <TextField
            label="Case number" size="small" value={caseNumber} onChange={(e) => setCaseNumber(e.target.value)} sx={{ width: 130 }}
            onKeyDown={(e) => { if (e.key === "Enter") e.preventDefault(); }} // Enter here must not add the rule
          />
          <Button
            variant="outlined" disabled={!complete || caseId === null || trial.isPending} sx={{ textTransform: "none" }}
            onClick={() => trial.mutate({ ...written, case_id: caseId! })}
          >
            Test on case
          </Button>
          <Button type="submit" variant="contained" disabled={!name.trim() || !complete || create.isPending} sx={{ textTransform: "none" }}>
            Add rule
          </Button>
        </Stack>
        {current && trial.data ? (
          <Alert severity={trial.data.matched ? "success" : "info"} sx={{ py: 0.5, overflowWrap: "anywhere" }}>
            {trial.data.matched ? `Matches in ${trial.data.field}: ${trial.data.excerpt}` : `Does not match case ${trial.variables?.case_id}.`}
          </Alert>
        ) : null}
        {current && trial.isError ? <Alert severity="warning" sx={{ py: 0.5 }}>{problem(trial.error, "Could not test the rule.")}</Alert> : null}
        {refused ? <Alert severity="warning" sx={{ py: 0.5 }}>{problem(create.error)}</Alert> : null}
      </Stack>

      {rules.isLoading ? <CircularProgress size={18} /> : null}
      {rules.isError ? <Alert severity="warning">Could not load the rules.</Alert> : null}
      {rules.data && rules.data.length === 0 ? <EmptyList message="No watch rules yet." /> : null}
      {(toggle.isError || remove.isError) ? <Alert severity="warning" sx={{ py: 0.5 }}>Could not change the rule.</Alert> : null}

      <Box component="ul" sx={{ listStyle: "none", m: 0, p: 0 }}>
        {(rules.data ?? []).map((r) => (
          <Stack
            key={r.id} component="li" direction="row" spacing={1}
            sx={{ alignItems: "center", py: 0.75, borderTop: 1, borderColor: "divider" }}
          >
            <Switch
              size="small" checked={r.enabled} disabled={toggle.isPending}
              onChange={() => toggle.mutate(r)}
              slotProps={{ input: { "aria-label": `Enable ${r.name}` } }}
            />
            <Box sx={{ flex: 1, minWidth: 0 }}>
              <Typography sx={{ fontWeight: 600 }}>{r.name}</Typography>
              <Typography variant="body2" sx={{ fontFamily: "monospace", overflowWrap: "anywhere" }} color="text.secondary">
                {shown(r)}
              </Typography>
              {r.conditions?.more?.map((c, i) => (
                <Typography key={i} variant="body2" sx={{ fontFamily: "monospace", overflowWrap: "anywhere" }} color="text.secondary">
                  {r.conditions.join === "any" ? "or" : "and"} {shown(c)} ({where(c.fields)})
                </Typography>
              ))}
              <Typography variant="caption" color="text.secondary">
                {r.hit_count ? `${r.hit_count} ${r.hit_count === 1 ? "hit" : "hits"}, last ${fmtDate(r.last_hit)}` : "no hits yet"}
              </Typography>
            </Box>
            <Typography variant="caption" color="text.secondary">
              {where(r.fields)}
            </Typography>
            <IconButton
              size="small" title="Delete" aria-label={`Delete ${r.name}`}
              disabled={remove.isPending} onClick={() => { setDeleting(r); setAsking(true); }} sx={{ color: "error.main" }}
            >
              <DeleteOutlined sx={{ fontSize: 16 }} />
            </IconButton>
          </Stack>
        ))}
      </Box>

      <ConfirmDialog
        open={asking} destructive title="Delete rule" confirmLabel="Delete rule"
        body={`Delete the watch rule "${deleting?.name ?? ""}"? This cannot be undone.`}
        onCancel={() => setAsking(false)}
        onConfirm={() => { if (asking && deleting) remove.mutate(deleting); setAsking(false); }}
      />
    </Stack>
  );
}
