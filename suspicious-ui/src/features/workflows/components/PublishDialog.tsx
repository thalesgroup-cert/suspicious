import * as React from "react";
import { Button, Dialog, DialogActions, DialogContent, DialogTitle, TextField } from "@mui/material";

type Props = { open: boolean; busy: boolean; onClose: () => void; onPublish: (note: string) => void };

export default function PublishDialog({ open, busy, onClose, onPublish }: Props) {
  const [note, setNote] = React.useState("");
  return (
    <Dialog open={open} onClose={onClose} fullWidth maxWidth="xs">
      <form onSubmit={(e) => { e.preventDefault(); onPublish(note.trim()); }}>
        <DialogTitle>Publish this workflow</DialogTitle>
        <DialogContent>
          <TextField autoFocus fullWidth margin="dense" size="small" label="Note" value={note}
            helperText="What changed. Shown in the history." slotProps={{ htmlInput: { maxLength: 200 } }}
            onChange={(e) => setNote(e.target.value)} />
        </DialogContent>
        <DialogActions>
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="contained" disabled={busy}>Publish</Button>
        </DialogActions>
      </form>
    </Dialog>
  );
}
