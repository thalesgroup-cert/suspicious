import * as React from "react";
import { ListSubheader, Menu, MenuItem, TextField } from "@mui/material";

import type { CheckInfo } from "../api";

type Props = {
  anchor: { top: number; left: number } | null;
  checks: CheckInfo[];
  full: boolean;
  /** Offer a decision too; off where another button adds one. */
  decision?: boolean;
  onPick: (pick: CheckInfo | "decision") => void;
  onClose: () => void;
};

/** What to put on a way: a check, grouped by layer, or a decision, narrowed by what is typed. Off when the workflow is full. */
export default function AddMenu({ anchor, checks, full, decision = true, onPick, onClose }: Props) {
  const [typed, setTyped] = React.useState("");
  const wanted = typed.trim().toLowerCase();
  const matches = (text: string) => text.toLowerCase().includes(wanted);
  const shown = checks.filter((c) => matches(c.label) || matches(c.layer));
  const withDecision = decision && matches("Decision");
  const layers = [...new Set(shown.map((c) => c.layer))];
  return (
    <Menu open={!!anchor} anchorReference="anchorPosition" anchorPosition={anchor ?? undefined} onClose={onClose}
      autoFocus={false} disableAutoFocusItem slotProps={{ paper: { sx: { maxHeight: 420, width: 280 } },
        transition: { onExited: () => setTyped("") } }}>
      <ListSubheader sx={{ pt: 1 }}>
        <TextField size="small" fullWidth autoFocus label="Search steps" value={typed} onChange={(e) => setTyped(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Escape" || e.key === "Tab") return;
            e.stopPropagation(); // the menu would take the letters to jump between its items
            const first = shown[0] ?? (withDecision ? "decision" : undefined);
            if (e.key === "Enter" && first && !full) onPick(first);
          }} />
      </ListSubheader>
      {withDecision && <MenuItem disabled={full} onClick={() => onPick("decision")}>Decision</MenuItem>}
      {layers.flatMap((layer) => [
        <ListSubheader key={`h-${layer}`} sx={{ position: "static" }}>{layer}</ListSubheader>,
        ...shown.filter((c) => c.layer === layer).map((c) => (
          <MenuItem key={c.key} disabled={full} onClick={() => onPick(c)}>{c.label}</MenuItem>
        )),
      ])}
      {shown.length === 0 && !withDecision && <MenuItem disabled>No step matches</MenuItem>}
    </Menu>
  );
}
