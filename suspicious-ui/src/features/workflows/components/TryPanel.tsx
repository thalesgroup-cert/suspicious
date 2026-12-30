import * as React from "react";
import { Alert, Button, List, ListItem, ListItemText, Stack, TextField, ToggleButton, ToggleButtonGroup, Typography } from "@mui/material";

import { WorkflowRunView } from "@/features/investigation/components/WorkflowRunSection";

import type { Problem, TryResult } from "../api";
import { useTry, type TryInput } from "../hooks";

type Props = {
  workflowId: number; dirty: boolean; revision: number; onSaveFirst: () => Promise<boolean>;
  /** The last run that answered, or null; the editor draws it on the graph. */
  onResult?: (run: TryResult | null) => void;
};

type Failure = { status?: number; data?: { detail?: unknown; problems?: Problem[]; suggestions?: number[] } };

function refusal(error: unknown): { text: string; problems: Problem[]; suggestions: number[] } {
  const { status, data } = ((error as { response?: Failure })?.response ?? {}) as Failure;
  const detail = typeof data?.detail === "string" ? data.detail : null;
  if (status === 404) {
    return { text: "Investigation not found.", problems: [], suggestions: Array.isArray(data?.suggestions) ? data.suggestions : [] };
  }
  if (status === 400 && Array.isArray(data?.problems)) {
    return { text: detail ?? "The workflow has problems.", problems: data.problems, suggestions: [] };
  }
  return { text: detail ?? "The try failed.", problems: [], suggestions: [] };
}

/** Run the saved draft on a past mail case. Nothing is written: the case keeps its verdict. */
export default function TryPanel({ workflowId, dirty, revision, onSaveFirst, onResult }: Props) {
  const attempt = useTry();
  const answered = attempt.data ?? null;
  const [triedAt, setTriedAt] = React.useState<number | null>(null);
  // read when the answer arrives: "Save and try" moves the revision after the click that started it
  const latest = React.useRef(revision);
  React.useEffect(() => { latest.current = revision; }, [revision]);
  const run = (v: TryInput) => attempt.mutate(v, { onSuccess: () => setTriedAt(latest.current) });
  const [source, setSource] = React.useState<"case" | "mail">("case");
  const [mail, setMail] = React.useState("");
  React.useEffect(() => { onResult?.(answered); }, [answered, onResult]);
  const [number, setNumber] = React.useState("");
  const caseId = Number(number);
  const valid = source === "mail" ? mail.trim().length > 0 && mail.length <= 2_000_000 : Number.isInteger(caseId) && caseId > 0;
  const input = (): TryInput => (source === "mail" ? { id: workflowId, mail } : { id: workflowId, caseId });
  const failed = attempt.isError ? refusal(attempt.error) : null;
  // a refusal belongs to the draft it came from
  const { reset } = attempt;
  const refused = attempt.isError;
  React.useEffect(() => { if (refused) reset(); }, [revision]); // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <Stack spacing={1.5}>
      <ToggleButtonGroup exclusive size="small" aria-label="Try on" value={source}
        onChange={(_, next: "case" | "mail" | null) => next && setSource(next)} sx={{ alignSelf: "flex-start" }}>
        <ToggleButton value="case">A past case</ToggleButton>
        <ToggleButton value="mail">A pasted mail</ToggleButton>
      </ToggleButtonGroup>
      <Stack direction="row" spacing={1} sx={{ alignItems: "flex-start" }}>
        {source === "case" ? (
          <TextField size="small" type="number" label="Investigation number" value={number}
            onChange={(e) => setNumber(e.target.value)} />
        ) : (
          <TextField size="small" multiline minRows={4} maxRows={12} label="Mail text" value={mail} sx={{ minWidth: 360 }}
            onChange={(e) => setMail(e.target.value)}
            helperText="The whole mail with its headers. It is read for this try only; nothing is stored. Checks that need a stored case have no data on it." />
        )}
        <Button variant="outlined" disabled={!valid || attempt.isPending || dirty} onClick={() => run(input())}>Try</Button>
        {dirty && (
          <Button variant="contained" disabled={!valid || attempt.isPending}
            onClick={async () => { if (await onSaveFirst()) run(input()); }}>Save and try</Button>
        )}
      </Stack>
      {attempt.data && (
        <Typography variant="body2" color="text.secondary">
          {triedAt !== null && triedAt !== revision ? "Tried on the saved draft." : "Tried on the saved draft. The Graph view shows the path it took."}
        </Typography>
      )}
      {dirty && <Alert severity="warning">Your unsaved changes are not tried. Save the draft first.</Alert>}
      {failed && (
        <Alert severity="error">
          {failed.text}
          {failed.suggestions.length > 0 && (
            <Stack direction="row" spacing={1} sx={{ alignItems: "center", flexWrap: "wrap", mt: 0.5 }}>
              <Typography variant="body2">Recent mail cases:</Typography>
              {failed.suggestions.map((id) => (
                <Button key={id} size="small" aria-label={`Use #${id}`} onClick={() => setNumber(String(id))}>{`#${id}`}</Button>
              ))}
            </Stack>
          )}
          {failed.problems.length > 0 && (
            <List dense disablePadding aria-label="Problems of the workflow">
              {failed.problems.map((p, i) => <ListItem key={i} disablePadding><ListItemText primary={p.message} /></ListItem>)}
            </List>
          )}
        </Alert>
      )}
      {attempt.data && (
        <>
          {attempt.data.reports_expired && (
            <Alert severity="info">Reports older than 30 days are deleted: those checks ran without them</Alert>
          )}
          {triedAt !== null && triedAt !== revision && <Alert severity="info">The draft was changed since this try.</Alert>}
          {dirty && <Alert severity="warning">This result is of the saved draft, not of your changes.</Alert>}
          <WorkflowRunView run={attempt.data} />
        </>
      )}
    </Stack>
  );
}
