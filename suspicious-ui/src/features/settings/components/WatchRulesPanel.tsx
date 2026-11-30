import * as React from "react";
import {
  Alert, Box, Button, Checkbox, Chip, CircularProgress, FormControlLabel, IconButton, Stack, Switch, TextField, Typography,
} from "@mui/material";
import { DeleteOutlined } from "@mui/icons-material";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import {
  WATCH_FIELDS, createWatchRule, deleteWatchRule, listWatchRules, updateWatchRule,
  type WatchField, type WatchRule,
} from "@/features/settings/api";
import { EmptyList } from "@/features/settings/components/cards";

const KEY = ["settings", "watch-rules"];

function problem(err: unknown): string {
  const data = (err as { response?: { data?: Record<string, unknown> } })?.response?.data;
  const first = data && Object.values(data)[0];
  return String(Array.isArray(first) ? first[0] : first ?? "Could not save the rule.");
}

export function WatchRulesPanel() {
  const qc = useQueryClient();
  const [name, setName] = React.useState("");
  const [pattern, setPattern] = React.useState("");
  const [isRegex, setIsRegex] = React.useState(false);
  const [fields, setFields] = React.useState<WatchField[]>([]);

  const rules = useQuery<WatchRule[]>({ queryKey: KEY, queryFn: listWatchRules, retry: false });
  const refresh = () => qc.invalidateQueries({ queryKey: KEY });

  const create = useMutation({
    mutationFn: () => createWatchRule({ name: name.trim(), pattern, is_regex: isRegex, fields }),
    onSuccess: () => { setName(""); setPattern(""); setIsRegex(false); setFields([]); return refresh(); },
  });
  const toggle = useMutation({
    mutationFn: (r: WatchRule) => updateWatchRule(r.id, { enabled: !r.enabled }),
    onSuccess: refresh,
  });
  const remove = useMutation({ mutationFn: (r: WatchRule) => deleteWatchRule(r.id), onSuccess: refresh });

  const toggleField = (f: WatchField) =>
    setFields((cur) => (cur.includes(f) ? cur.filter((x) => x !== f) : [...cur, f]));

  return (
    <Stack spacing={2}>
      <Typography variant="body2" color="text.secondary">
        A case that contains one of these patterns is marked on the case and, when the Pattern watch connector has
        recipients, mailed to them once. It never changes the verdict. Matching is not case-sensitive.
      </Typography>

      <Stack
        component="form"
        spacing={1.25}
        onSubmit={(e) => { e.preventDefault(); create.mutate(); }}
        aria-label="Add a watch rule"
      >
        <Stack direction={{ xs: "column", sm: "row" }} spacing={1.25}>
          <TextField label="Name" size="small" value={name} onChange={(e) => setName(e.target.value)} sx={{ minWidth: 200 }} />
          <TextField
            label="Pattern" size="small" fullWidth value={pattern} onChange={(e) => setPattern(e.target.value)}
            slotProps={{ htmlInput: { style: { fontFamily: "monospace" } } }}
          />
        </Stack>
        <Stack direction="row" useFlexGap spacing={1} sx={{ flexWrap: "wrap", alignItems: "center" }}>
          <FormControlLabel
            control={<Checkbox size="small" checked={isRegex} onChange={(e) => setIsRegex(e.target.checked)} />}
            label="Regular expression"
          />
          <Typography variant="caption" color="text.secondary">Look in (none selected: everywhere):</Typography>
          {WATCH_FIELDS.map((f) => (
            <Chip
              key={f} size="small" label={f} clickable
              color={fields.includes(f) ? "primary" : "default"}
              variant={fields.includes(f) ? "filled" : "outlined"}
              aria-pressed={fields.includes(f)}
              onClick={() => toggleField(f)}
            />
          ))}
          <Box sx={{ flex: 1 }} />
          <Button type="submit" variant="contained" disabled={!name.trim() || !pattern.trim() || create.isPending} sx={{ textTransform: "none" }}>
            Add rule
          </Button>
        </Stack>
        {create.isError ? <Alert severity="warning" sx={{ py: 0.5 }}>{problem(create.error)}</Alert> : null}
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
                {r.is_regex ? `/${r.pattern}/` : r.pattern}
              </Typography>
            </Box>
            <Typography variant="caption" color="text.secondary">
              {r.fields.length ? r.fields.join(", ") : "everywhere"}
            </Typography>
            <IconButton
              size="small" title="Delete" aria-label={`Delete ${r.name}`}
              disabled={remove.isPending} onClick={() => remove.mutate(r)} sx={{ color: "error.main" }}
            >
              <DeleteOutlined sx={{ fontSize: 16 }} />
            </IconButton>
          </Stack>
        ))}
      </Box>
    </Stack>
  );
}
