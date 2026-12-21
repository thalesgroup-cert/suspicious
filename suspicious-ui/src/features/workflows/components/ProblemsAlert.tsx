import { Alert, List, ListItem, ListItemButton, ListItemText, Typography } from "@mui/material";

import type { Problem } from "../api";

type Props = { problems: Problem[]; stale?: boolean; label: (block: string) => string; onSelect: (block: string) => void };

/** What the server found wrong with the saved draft; each line jumps to its step. */
export default function ProblemsAlert({ problems, stale = false, label, onSelect }: Props) {
  if (problems.length === 0) return null;
  return (
    <Alert severity="error">
      {`${problems.length} ${problems.length === 1 ? "problem" : "problems"} to fix before publishing`}
      {stale
        ? <Typography variant="body2">Found at the last Check. Your edits since then are not checked yet.</Typography>
        : <Typography variant="body2">The draft is saved as it is. It cannot be published until these are fixed.</Typography>}
      <List dense disablePadding aria-label="Problems" sx={{ maxHeight: 240, overflowY: "auto" }}>
        {problems.map((p, i) => (
          <ListItem key={i} disablePadding>
            <ListItemButton onClick={() => onSelect(p.block)} disabled={!p.block}>
              <ListItemText primary={p.message} secondary={p.block ? label(p.block) : undefined} />
            </ListItemButton>
          </ListItem>
        ))}
      </List>
    </Alert>
  );
}
