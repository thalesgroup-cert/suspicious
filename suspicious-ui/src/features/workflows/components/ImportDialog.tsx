import * as React from "react";
import { Alert, Button, Dialog, DialogActions, DialogContent, DialogTitle, TextField } from "@mui/material";
import { useNavigate } from "react-router";

import type { Problem } from "../api";
import { useCreate } from "../hooks";
import { readFile, type WorkflowFile } from "../transfer";

type Props = { open: boolean; onClose: () => void };

function refusal(error: unknown): { text: string; problems: Problem[] } {
  const data = (error as { response?: { data?: { detail?: unknown; problems?: Problem[] } } })?.response?.data;
  return {
    text: typeof data?.detail === "string" ? data.detail : "The workflow could not be imported.",
    problems: Array.isArray(data?.problems) ? data.problems : [],
  };
}

/** A new workflow from an exported file. The server refuses one that would not pass Check, and creates nothing. */
export default function ImportDialog({ open, onClose }: Props) {
  const navigate = useNavigate();
  const create = useCreate();
  const [file, setFile] = React.useState<WorkflowFile | null>(null);
  const [unreadable, setUnreadable] = React.useState<string | null>(null);
  const [name, setName] = React.useState("");
  const failed = create.isError ? refusal(create.error) : null;

  async function read(chosen: File | undefined) {
    create.reset();
    setFile(null);
    setUnreadable(null);
    setName("");
    if (!chosen) return;
    try {
      const found = readFile(await chosen.text());
      setFile(found);
      setName(found.name.slice(0, 100));
    } catch (error) {
      setUnreadable((error as Error).message);
    }
  }

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    if (!file) return;
    try {
      const made = await create.mutateAsync({ name, definition: file.definition });
      onClose();
      navigate(`/workflows/${made.id}`);
    } catch {
      // shown below, from create.error
    }
  }

  return (
    <Dialog open={open} onClose={onClose} fullWidth maxWidth="xs" component="form" onSubmit={submit}>
      <DialogTitle>Import a workflow</DialogTitle>
      <DialogContent sx={{ display: "grid", gap: 2, pt: "8px !important" }}>
        {unreadable && <Alert severity="error">{unreadable}</Alert>}
        {failed && (
          <Alert severity="error">
            {failed.text}
            {failed.problems.map((p, i) => <div key={i}>{p.message}</div>)}
          </Alert>
        )}
        <input type="file" accept=".json,application/json" aria-label="Workflow file"
          onChange={(e) => void read(e.target.files?.[0])} />
        <TextField label="Name" value={name} onChange={(e) => { setName(e.target.value); if (create.isError) create.reset(); }} required
          slotProps={{ htmlInput: { maxLength: 100 } }} />
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>Cancel</Button>
        <Button type="submit" variant="contained" disabled={!file || !name.trim() || create.isPending}>Import</Button>
      </DialogActions>
    </Dialog>
  );
}
