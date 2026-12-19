import * as React from "react";
import { Alert, Button, Dialog, DialogActions, DialogContent, DialogTitle, TextField } from "@mui/material";

import { ConfirmDialog } from "@/features/settings/components/ConfirmDialog";

import { useDelete, useRename } from "../hooks";

/** Rename and delete, for a workflow that is not shipped. */
export default function ManageWorkflow({ id, name, onDeleted }: { id: number; name: string; onDeleted(): void }) {
  const [renaming, setRenaming] = React.useState<string | null>(null);
  const [deleting, setDeleting] = React.useState(false);
  const rename = useRename();
  const remove = useDelete();
  const close = () => { setRenaming(null); rename.reset(); };
  const refusal = (rename.error as { response?: { data?: { detail?: string } } } | null)?.response?.data?.detail;

  return (
    <>
      <Button onClick={() => setRenaming(name)}>Rename</Button>
      <Button color="error" aria-label="Delete workflow" onClick={() => setDeleting(true)}>Delete</Button>
      <Dialog open={renaming !== null} onClose={close} fullWidth maxWidth="xs" aria-label="Rename this workflow">
        <form onSubmit={(e) => { e.preventDefault(); rename.mutate({ id, name: renaming ?? "" }, { onSuccess: close }); }}>
          <DialogTitle component="div">Rename this workflow</DialogTitle>
          <DialogContent>
            <TextField autoFocus fullWidth margin="dense" label="New name" value={renaming ?? ""}
              onChange={(e) => { setRenaming(e.target.value); if (rename.isError) rename.reset(); }} slotProps={{ htmlInput: { maxLength: 100 } }} />
            {rename.isError && <Alert severity="warning">{refusal ?? "Could not rename it."}</Alert>}
          </DialogContent>
          <DialogActions>
            <Button onClick={close}>Cancel</Button>
            <Button type="submit" variant="contained" disabled={!renaming?.trim() || rename.isPending}>Save name</Button>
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
