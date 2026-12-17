import { Alert, List, ListItem, ListItemButton, ListItemText } from "@mui/material";

import type { Problem } from "../api";

type Props = { problems: Problem[]; label: (block: string) => string; onSelect: (block: string) => void };

/** What the server found wrong with the saved draft; each line jumps to its step. */
export default function ProblemsAlert({ problems, label, onSelect }: Props) {
  if (problems.length === 0) return null;
  return (
    <Alert severity="error">
      {`${problems.length} ${problems.length === 1 ? "problem" : "problems"} to fix before publishing`}
      <List dense disablePadding aria-label="Problems">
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
