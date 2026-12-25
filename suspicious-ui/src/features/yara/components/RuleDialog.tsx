import * as React from "react";
import {
  Alert, Button, Dialog, DialogActions, DialogContent, DialogTitle, FormControlLabel, LinearProgress, List, ListItem,
  ListItemText,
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
  // never from a cache: what is saved must be what was read, at the revision it was read at
  const query = useQuery({
    queryKey: ["yara-rules", id], queryFn: () => getRule(id as number), enabled: id !== null, retry: false,
    staleTime: 0, gcTime: 0, refetchOnWindowFocus: false,
  });
  const dirty = React.useRef(false);
  const [asking, setAsking] = React.useState(false);
  const close = () => (dirty.current ? setAsking(true) : onClose());
  const setDirty = React.useCallback((value: boolean) => { dirty.current = value; }, []);
  const editor = { asking, onDirty: setDirty, onClose, onCancel: close, onKeep: () => setAsking(false) };
  return (
    <Dialog open onClose={close} fullWidth maxWidth="md" aria-labelledby="yara-rule-title">
      <DialogTitle id="yara-rule-title">{id === null ? "New rule" : "Edit rule"}</DialogTitle>
      {id === null && <Editor rule={null} {...editor} />}
      {query.isLoading && <DialogContent><LinearProgress aria-label="Loading the rule" /></DialogContent>}
      {query.data && <Editor key={query.data.id} rule={query.data} {...editor} />}
      {query.isError && <DialogContent><Alert severity="error">Could not load the rule.</Alert></DialogContent>}
    </Dialog>
  );
}

type EditorProps = {
  rule: YaraRuleDetail | null; asking: boolean; onDirty: (dirty: boolean) => void;
  onClose: () => void; onCancel: () => void; onKeep: () => void;
};

function Editor({ rule, asking, onDirty, onClose, onCancel, onKeep }: EditorProps) {
  const qc = useQueryClient();
  // what was read when the dialog opened: a later refetch must not move the revision under the typed text
  const [read] = React.useState(rule);
  const [name, setName] = React.useState(read?.name ?? "");
  const [text, setText] = React.useState(read?.text ?? TEMPLATE);
  const [enabled, setEnabled] = React.useState(read?.enabled ?? true);
  const [before, setBefore] = React.useState<string | null>(null);
  const [number, setNumber] = React.useState("");
  const caseId = Number(number);
  React.useEffect(() => {
    onDirty(name !== (read?.name ?? "") || text !== (read?.text ?? TEMPLATE) || enabled !== (read?.enabled ?? true));
  }, [name, text, enabled, read, onDirty]);
  const save = useMutation({
    mutationFn: () => read
      ? updateRule(read.id, { revision: read.revision, name, text, enabled })
      : createRule({ name, text, enabled }),
    // the list only: a detail refetched as the dialog closes could be taken for current when it is opened again
    onSuccess: () => { void qc.invalidateQueries({ queryKey: ["yara-rules"], exact: true }); onClose(); },
  });
  const attempt = useMutation({ mutationFn: () => tryRule(text, caseId) });
  // a result belongs to the text and the case it came from
  const { reset } = attempt;
  React.useEffect(() => { reset(); }, [text, number, reset]);

  return (
    <>
      <DialogContent>
        <Stack spacing={2} sx={{ pt: 1 }}>
          <TextField required label="Name" value={name} onChange={(e) => setName(e.target.value)}
            helperText="Letters, digits, spaces, dots, dashes and underscores. A match shows as web/name/rule." />
          <TextField required multiline minRows={10} maxRows={24} label="Rule text" value={text}
            onChange={(e) => setText(e.target.value)} spellCheck={false}
            slotProps={{ htmlInput: { style: { fontFamily: "monospace" } } }} />
          {before !== null && (
            <Alert severity="info" action={<Button size="small" onClick={() => { setText(before); setBefore(null); }}>Undo</Button>}>
              Your text was replaced by an earlier one.
            </Alert>
          )}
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
                    secondaryAction={h.text !== text && (
                      <Button size="small" aria-label={`Use the text of ${when(h.at)}, ${h.action}`}
                        onClick={() => { setBefore(before ?? text); setText(h.text); }}>Use this text</Button>
                    )}>
                    <ListItemText primary={`${h.action} by ${h.by ?? "a removed account"}`} secondary={when(h.at)} />
                  </ListItem>
                ))}
              </List>
            </>
          )}
        </Stack>
      </DialogContent>
      {asking && (
        <Alert severity="warning" sx={{ mx: 3 }} action={
          <>
            <Button size="small" onClick={onKeep}>Keep editing</Button>
            <Button size="small" color="error" onClick={onClose}>Discard</Button>
          </>
        }>Discard your changes?</Alert>
      )}
      <DialogActions>
        <Button onClick={onCancel}>Cancel</Button>
        <Button variant="contained" disabled={!name.trim() || !text.trim() || save.isPending} onClick={() => save.mutate()}>Save</Button>
      </DialogActions>
    </>
  );
}
