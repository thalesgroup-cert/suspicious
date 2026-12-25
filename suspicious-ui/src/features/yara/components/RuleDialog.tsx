import * as React from "react";
import {
  Alert, Button, Dialog, DialogActions, DialogContent, DialogTitle, FormControlLabel, List, ListItem, ListItemText,
  Stack, Switch, TextField, Typography,
} from "@mui/material";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { createRule, getRule, tryRule, updateRule, type YaraRuleDetail } from "../api";
import { refusal, when } from "../format";

const TEMPLATE = `rule my_rule
{
    meta:
        points = 4
    strings:
        $a = "text to look for" nocase
    condition:
        $a
}
`;

/** `id` null: a new rule. */
export default function RuleDialog({ id, onClose }: { id: number | null; onClose: () => void }) {
  const query = useQuery({ queryKey: ["yara-rules", id], queryFn: () => getRule(id as number), enabled: id !== null, retry: false });
  return (
    <Dialog open onClose={onClose} fullWidth maxWidth="md" aria-labelledby="yara-rule-title">
      <DialogTitle id="yara-rule-title">{id === null ? "New rule" : "Edit rule"}</DialogTitle>
      {id === null && <Editor rule={null} onClose={onClose} />}
      {query.data && <Editor key={query.data.id} rule={query.data} onClose={onClose} />}
      {query.isError && <DialogContent><Alert severity="error">Could not load the rule.</Alert></DialogContent>}
    </Dialog>
  );
}

function Editor({ rule, onClose }: { rule: YaraRuleDetail | null; onClose: () => void }) {
  const qc = useQueryClient();
  const [name, setName] = React.useState(rule?.name ?? "");
  const [text, setText] = React.useState(rule?.text ?? TEMPLATE);
  const [enabled, setEnabled] = React.useState(rule?.enabled ?? true);
  const [number, setNumber] = React.useState("");
  const caseId = Number(number);
  const save = useMutation({
    mutationFn: () => rule
      ? updateRule(rule.id, { revision: rule.revision, name, text, enabled })
      : createRule({ name, text, enabled }),
    onSuccess: () => { void qc.invalidateQueries({ queryKey: ["yara-rules"] }); onClose(); },
  });
  const attempt = useMutation({ mutationFn: () => tryRule(text, caseId) });

  return (
    <>
      <DialogContent>
        <Stack spacing={2} sx={{ pt: 1 }}>
          <TextField required label="Name" value={name} onChange={(e) => setName(e.target.value)}
            helperText="Letters, digits, spaces, dots, dashes and underscores. A match shows as web/name/rule." />
          <TextField required multiline minRows={10} maxRows={24} label="Rule text" value={text}
            onChange={(e) => setText(e.target.value)} spellCheck={false}
            slotProps={{ htmlInput: { style: { fontFamily: "monospace" } } }} />
          <FormControlLabel label="On" control={<Switch checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />} />
          {save.isError && <Alert severity="error">{refusal(save.error)}</Alert>}

          <Stack direction="row" spacing={1} sx={{ alignItems: "flex-start" }}>
            <TextField size="small" type="number" label="Investigation number" value={number}
              onChange={(e) => setNumber(e.target.value)} />
            <Button variant="outlined" disabled={!Number.isInteger(caseId) || caseId <= 0 || attempt.isPending}
              onClick={() => attempt.mutate()}>Try</Button>
          </Stack>
          {attempt.isError && <Alert severity="error">{refusal(attempt.error)}</Alert>}
          {attempt.data && (
            <Alert severity={attempt.data.matched ? "warning" : "info"}>
              {attempt.data.matched ? "The text in the editor matches." : "The text in the editor matches nothing it scanned."}
              {attempt.data.results.filter((r) => r.matches > 0 || r.status !== "done").map((r, i) => (
                <Typography key={i} variant="body2">{r.item ? `${r.item}: ${r.detail}` : r.detail}</Typography>
              ))}
            </Alert>
          )}

          {rule && (
            <>
              <Typography variant="subtitle2" component="h3">History</Typography>
              <List dense disablePadding>
                {rule.history.map((h, i) => (
                  <ListItem key={i} disableGutters
                    secondaryAction={h.text !== text && <Button size="small" onClick={() => setText(h.text)}>Use this text</Button>}>
                    <ListItemText primary={`${h.action} by ${h.by ?? "a removed account"}`} secondary={when(h.at)} />
                  </ListItem>
                ))}
              </List>
            </>
          )}
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>Cancel</Button>
        <Button variant="contained" disabled={!name.trim() || !text.trim() || save.isPending} onClick={() => save.mutate()}>Save</Button>
      </DialogActions>
    </>
  );
}
