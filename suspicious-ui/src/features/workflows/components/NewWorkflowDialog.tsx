import * as React from "react";
import { Alert, Button, Dialog, DialogActions, DialogContent, DialogTitle, TextField } from "@mui/material";
import { useNavigate } from "react-router";

import type { WorkflowSummary } from "../api";
import { useCreate } from "../hooks";

type Props = { open: boolean; workflows: WorkflowSummary[]; defaultCopyId?: number; onClose: () => void };

function reason(error: unknown): string {
  const data = (error as { response?: { data?: { detail?: unknown } } })?.response?.data;
  return typeof data?.detail === "string" ? data.detail : "The workflow could not be created.";
}

export default function NewWorkflowDialog({ open, workflows: all, defaultCopyId, onClose }: Props) {
  const workflows = all.filter((w) => !w.archived || w.id === defaultCopyId);
  const navigate = useNavigate();
  const create = useCreate();
  const fallback = defaultCopyId ?? (workflows.find((w) => w.running) ?? workflows[0])?.id;
  const [name, setName] = React.useState("");
  const [source, setSource] = React.useState<number | null>(null);
  const copyOf = source ?? fallback;

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    if (copyOf === undefined) return;
    try {
      const made = await create.mutateAsync({ name, copy_of: copyOf });
      onClose();
      navigate(`/workflows/${made.id}`);
    } catch {
      // shown below, from create.error
    }
  }

  return (
    <Dialog open={open} onClose={onClose} fullWidth maxWidth="xs" component="form" onSubmit={submit}>
      <DialogTitle>New workflow</DialogTitle>
      <DialogContent sx={{ display: "grid", gap: 2, pt: "8px !important" }}>
        {create.isError && <Alert severity="error">{reason(create.error)}</Alert>}
        <TextField label="Name" value={name} onChange={(e) => setName(e.target.value)} required autoFocus
          slotProps={{ htmlInput: { maxLength: 100 } }} />
        <TextField label="Copy of" select value={copyOf ?? ""} onChange={(e) => setSource(Number(e.target.value))}
          slotProps={{ select: { native: true } }}>
          {workflows.map((w) => <option key={w.id} value={w.id}>{w.name}</option>)}
        </TextField>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>Cancel</Button>
        <Button type="submit" variant="contained" disabled={!name.trim() || create.isPending}>Create</Button>
      </DialogActions>
    </Dialog>
  );
}
