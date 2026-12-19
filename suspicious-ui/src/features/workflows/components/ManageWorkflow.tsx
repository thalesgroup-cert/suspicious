import * as React from "react";
import { Alert, Button, Dialog, DialogActions, DialogContent, DialogTitle, TextField } from "@mui/material";

import { ConfirmDialog } from "@/features/settings/components/ConfirmDialog";

import type { WorkflowSummary } from "../api";
import { useDelete, useUpdate } from "../hooks";

/** Name, description, archive and delete, for a workflow that is not shipped. */
export default function ManageWorkflow({ workflow, onDeleted }: { workflow: WorkflowSummary; onDeleted(): void }) {
  const { id, name, description = "", archived, running } = workflow;
  const [editing, setEditing] = React.useState<{ name: string; description: string } | null>(null);
  const [deleting, setDeleting] = React.useState(false);
  const save = useUpdate(false);
  const archive = useUpdate();
  const remove = useDelete();
  const close = () => { setEditing(null); save.reset(); };
  const type = (change: Partial<{ name: string; description: string }>) => {
    setEditing((cur) => cur && { ...cur, ...change });
    if (save.isError) save.reset(); // the refusal was about what was sent
  };
  const refusal = (save.error as { response?: { data?: { detail?: string } } } | null)?.response?.data?.detail;

  return (
    <>
      <Button onClick={() => setEditing({ name, description })}>Edit details</Button>
      {/* span: a disabled button shows no title of its own */}
      <span title={running ? "Run another workflow first" : undefined}>
        <Button disabled={running || archive.isPending} onClick={() => archive.mutate({ id, changes: { archived: !archived } })}>
          {archived ? "Unarchive" : "Archive"}
        </Button>
      </span>
      {/* sx, not only color: some themes recolour every text button */}
      <Button color="error" aria-label="Delete workflow" sx={{ color: "error.main", borderColor: "error.main" }}
        onClick={() => setDeleting(true)}>Delete</Button>
      <Dialog open={editing !== null} onClose={close} fullWidth maxWidth="sm" aria-label="Edit details">
        <form onSubmit={(e) => { e.preventDefault(); if (editing) save.mutate({ id, changes: editing }, { onSuccess: close }); }}>
          <DialogTitle component="div">Edit details</DialogTitle>
          <DialogContent>
            <TextField autoFocus fullWidth margin="dense" label="Workflow name" value={editing?.name ?? ""}
              onChange={(e) => type({ name: e.target.value })} slotProps={{ htmlInput: { maxLength: 100 } }} />
            <TextField fullWidth multiline minRows={2} margin="dense" label="Description" value={editing?.description ?? ""}
              onChange={(e) => type({ description: e.target.value })} slotProps={{ htmlInput: { maxLength: 500 } }} />
            {save.isError && <Alert severity="warning">{refusal ?? "Could not save the details."}</Alert>}
          </DialogContent>
          <DialogActions>
            <Button onClick={close}>Cancel</Button>
            <Button type="submit" variant="contained" disabled={!editing?.name.trim() || save.isPending}>Save details</Button>
          </DialogActions>
        </form>
      </Dialog>
      <ConfirmDialog open={deleting} title="Delete this workflow?" confirmLabel="Delete" destructive
        body={`"${name}", its draft and its published versions are removed. This cannot be undone.`}
        onConfirm={() => { setDeleting(false); remove.mutate(id, { onSuccess: onDeleted }); }}
        onCancel={() => setDeleting(false)} />
    </>
  );
}
