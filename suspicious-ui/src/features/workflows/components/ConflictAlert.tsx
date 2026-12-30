import { Alert, Button } from "@mui/material";

import type { Conflict } from "../api";
import { fmtDateTime } from "@/shared/lib/scoreUtils";

type Props = { conflict: Conflict; onLoadTheirs: () => void; onKeepMine: () => void };

/** Someone else saved or published this draft since it was opened. The edit on screen is untouched until the user picks. */
export default function ConflictAlert({ conflict, onLoadTheirs, onKeepMine }: Props) {
  const who = conflict.changedBy ?? "Someone";
  const when = conflict.changedAt ? fmtDateTime(conflict.changedAt) : "an unknown time";
  return (
    <Alert severity="warning" action={
      <>
        <Button color="inherit" onClick={onLoadTheirs}>Load their version</Button>
        <Button color="inherit" onClick={onKeepMine}>Keep mine</Button>
      </>
    }>
      {`${who} changed this draft at ${when}`}
    </Alert>
  );
}
