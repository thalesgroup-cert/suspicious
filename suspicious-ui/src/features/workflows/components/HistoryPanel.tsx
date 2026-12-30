import * as React from "react";
import { Button, List, ListItem, ListItemText, Stack, TextField, Typography } from "@mui/material";
import { useQueryClient } from "@tanstack/react-query";
import { useSnackbar } from "notistack";

import { getVersion } from "../api";
import type { VersionInfo } from "../api";
import { diff } from "../diff";
import { useVersion } from "../hooks";
import type { Definition } from "../model";
import { workflowKeys } from "../queryKeys";
import { fmtDateTime } from "@/shared/lib/scoreUtils";

type Props = {
  id: number;
  versions: VersionInfo[];
  currentNumber: number | null;
  onLoad: (definition: Definition) => void;
};

function Lines({ title, lines }: { title: string; lines: string[] }) {
  if (lines.length === 0) return null;
  return (
    <>
      <Typography variant="subtitle2" component="h3">{title}</Typography>
      <List dense disablePadding aria-label={title}>
        {lines.map((line, n) => <ListItem key={n} disablePadding><ListItemText primary={line} /></ListItem>)}
      </List>
    </>
  );
}

/** The published versions, and what changed between any two of them. Loading one into the draft is how to go back. */
export default function HistoryPanel({ id, versions, currentNumber, onLoad }: Props) {
  const qc = useQueryClient();
  const { enqueueSnackbar } = useSnackbar();
  const sorted = [...versions].sort((a, b) => b.number - a.number);
  const latest = currentNumber ?? sorted[0]?.number ?? null;
  const [newer, setNewer] = React.useState<number | null>(latest);
  const [older, setOlder] = React.useState<number | null>(() => sorted.find((v) => v.number < (latest ?? 0))?.number ?? latest);
  const a = useVersion(id, older);
  const b = useVersion(id, newer);

  async function load(number: number) {
    try {
      const v = await qc.fetchQuery({ queryKey: workflowKeys.version(id, number), queryFn: () => getVersion(id, number) });
      onLoad(v.definition);
    } catch {
      enqueueSnackbar("Could not load that version.", { variant: "error" });
    }
  }

  const select = (label: string, value: number | null, set: (n: number) => void) => (
    <TextField size="small" select label={label} value={value ?? ""} onChange={(e) => set(Number(e.target.value))}
      slotProps={{ select: { native: true } }}>
      {sorted.map((v) => <option key={v.number} value={v.number}>{v.number}</option>)}
    </TextField>
  );
  const d = a.data && b.data ? diff(a.data.definition, b.data.definition) : null;
  const empty = d && !d.added.length && !d.removed.length && !d.changed.length && !d.linksAdded.length && !d.linksRemoved.length;

  return (
    <Stack spacing={2}>
      <List dense disablePadding aria-label="Versions">
        {sorted.map((v) => (
          <ListItem key={v.number} secondaryAction={
            <Button size="small" aria-label={`Load version ${v.number} into draft`} onClick={() => load(v.number)}>Load into draft</Button>
          }>
            <ListItemText primary={`Version ${v.number}${v.note ? `: ${v.note}` : ""}`}
              secondary={`${v.published_by ?? "unknown"}, ${fmtDateTime(v.published_at)}`} />
          </ListItem>
        ))}
      </List>
      {sorted.length > 1 && (
        <>
          <Stack direction="row" spacing={1}>{select("Compare", newer, setNewer)}{select("with", older, setOlder)}</Stack>
          {(a.isError || b.isError) && <Typography color="error">Could not load a version.</Typography>}
          {d && (
            <Stack spacing={1}>
              {empty && <Typography>No differences</Typography>}
              <Lines title="Added steps" lines={d.added} />
              <Lines title="Removed steps" lines={d.removed} />
              <Lines title="Changed steps" lines={d.changed.map((c) => `${c.id}: ${c.what.join(", ")}`)} />
              <Lines title="Ways added" lines={d.linksAdded} />
              <Lines title="Ways removed" lines={d.linksRemoved} />
            </Stack>
          )}
        </>
      )}
    </Stack>
  );
}
