import * as React from "react";
import {
  Alert, Button, LinearProgress, Stack, Table, TableBody, TableCell, TableHead, TableRow, TextField, Typography,
} from "@mui/material";

import { useReplay, useStartReplay } from "../hooks";

type Props = { workflowId: number; dirty: boolean; revision?: number; onSaveFirst: () => Promise<boolean> };

function refusal(error: unknown): string {
  const data = (error as { response?: { data?: { detail?: unknown } } })?.response?.data;
  return typeof data?.detail === "string" ? data.detail : "The replay could not start.";
}

/** Run the saved draft over the latest finalized mail cases and set its verdicts beside today's. Nothing is written. */
export default function ReplayPanel({ workflowId, dirty, revision = 0, onSaveFirst }: Props) {
  const start = useStartReplay();
  const [count, setCount] = React.useState("50");
  // Kept for the tab, so a reload or a closed section finds the replay again.
  const storeKey = `workflow-replay:${workflowId}`;
  const [job, setJob] = React.useState<string | null>(() => sessionStorage.getItem(storeKey));
  const replay = useReplay(workflowId, job);
  // the replay before this one: its table stays on screen while the new one runs
  const [before, setBefore] = React.useState<string | null>(null);
  const earlierRun = useReplay(workflowId, before);
  const gone = replay.isError && (replay.error as { response?: { status?: number } })?.response?.status === 404;
  React.useEffect(() => { if (gone) sessionStorage.removeItem(storeKey); }, [gone, storeKey]);
  // The count follows the replay on screen the first time one arrives, so a reloaded table and its field agree.
  // only a replay reloaded from the tab is sized to its total; a fresh one keeps what was asked for
  const synced = React.useRef(job === null);
  React.useEffect(() => {
    if (synced.current || !replay.data?.total) return;
    synced.current = true;
    setCount(String(replay.data.total));
  }, [replay.data?.total]);
  // read when the replay starts: "Save and replay" moves the revision after the click
  const latest = React.useRef(revision);
  React.useEffect(() => { latest.current = revision; }, [revision]);
  const [ranAt, setRanAt] = React.useState<number | null>(null);
  const limit = Number(count);
  const valid = Number.isInteger(limit) && limit >= 1 && limit <= 200;
  const running = start.isPending || replay.data?.state === "running";

  async function go() {
    if (dirty && !(await onSaveFirst())) return;
    if (replay.data?.state === "done") setBefore(job);
    start.mutate({ id: workflowId, limit }, { onSuccess: (r) => { sessionStorage.setItem(storeKey, r.job); setJob(r.job); setRanAt(latest.current); } });
  }

  const data = gone ? undefined : replay.data;
  const earlier = data?.state === "running" && earlierRun.data?.state === "done";
  const shown = earlier ? earlierRun.data : data;
  const changed = shown?.rows.filter((r) => r.changed) ?? [];
  const changedOld = changed.filter((r) => r.reports_expired);

  return (
    <Stack spacing={1.5}>
      <Stack direction="row" spacing={1} sx={{ alignItems: "center" }}>
        <TextField size="small" type="number" label="Number of recent cases" value={count}
          onChange={(e) => setCount(e.target.value)} helperText="Between 1 and 200" error={!valid} />
        <Button variant={dirty ? "contained" : "outlined"} disabled={!valid || running} onClick={() => void go()}>
          {dirty ? "Save and replay" : "Replay"}
        </Button>
      </Stack>
      <Typography variant="body2" color="text.secondary">
        Runs the saved draft on the latest finalized mail cases you can analyse. Nothing is written: cases keep their verdicts.
      </Typography>
      {start.isError && <Alert severity="error">{refusal(start.error)}</Alert>}
      {replay.isError && !gone && <Alert severity="error">The progress could not be read.</Alert>}
      {data?.state === "failed" && <Alert severity="error">The replay stopped before it finished.</Alert>}
      {data && !start.isPending && (
        <>
          <LinearProgress variant="determinate" aria-label="Replay progress"
            value={data.total ? (100 * data.done) / data.total : 0} />
          <Typography variant="body2">{`${data.done} of ${data.total} cases`}</Typography>
        </>
      )}
      {shown && shown.rows.length > 0 && (
        <>
          {dirty && <Alert severity="info">These results are from the draft before your changes.</Alert>}
          {!dirty && ranAt !== null && ranAt !== revision && <Alert severity="info">The draft was saved again since this replay.</Alert>}
          {earlier && <Alert severity="info">These results are from the replay before this one.</Alert>}
          <Typography variant="subtitle2">
            {`${changed.length} of ${shown.rows.length} cases changed${changedOld.length ? `, ${changedOld.length} of them with deleted reports` : ""}`}
          </Typography>
          <Table size="small" aria-label="Verdicts of the draft on past cases">
            <TableHead>
              <TableRow><TableCell>Investigation</TableCell><TableCell>Date</TableCell><TableCell>Today</TableCell><TableCell>Draft</TableCell><TableCell>Points</TableCell><TableCell>Note</TableCell></TableRow>
            </TableHead>
            <TableBody>
              {shown.rows.map((r) => (
                <TableRow key={r.case_id} selected={!!r.changed}>
                  <TableCell>{`#${r.case_id}`}</TableCell>
                  <TableCell>{r.created?.slice(0, 10) ?? ""}</TableCell>
                  <TableCell>{r.today ?? ""}</TableCell>
                  <TableCell>{r.level ?? ""}</TableCell>
                  <TableCell>{r.points ?? ""}</TableCell>
                  <TableCell>
                    {r.error ?? (r.comparable === false ? `Not compared: today's verdict is ${r.today}` : r.changed ? "Changed" : "")}
                    {r.changed && r.reports_expired && (
                      <Typography variant="caption" sx={{ display: "block" }}>Reports deleted: this may not be the draft's doing</Typography>
                    )}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </>
      )}
    </Stack>
  );
}
