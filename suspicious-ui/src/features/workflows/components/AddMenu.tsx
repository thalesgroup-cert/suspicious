import { ListSubheader, Menu, MenuItem } from "@mui/material";

import type { CheckInfo } from "../api";

type Props = {
  anchor: { top: number; left: number } | null;
  checks: CheckInfo[];
  full: boolean;
  onPick: (pick: CheckInfo | "decision") => void;
  onClose: () => void;
};

/** What to put on a way: a check, grouped by layer, or a decision. Off when the workflow already has its most blocks. */
export default function AddMenu({ anchor, checks, full, onPick, onClose }: Props) {
  const layers = [...new Set(checks.map((c) => c.layer))];
  return (
    <Menu open={!!anchor} anchorReference="anchorPosition" anchorPosition={anchor ?? undefined} onClose={onClose}>
      <MenuItem disabled={full} onClick={() => onPick("decision")}>Decision</MenuItem>
      {layers.flatMap((layer) => [
        <ListSubheader key={`h-${layer}`}>{layer}</ListSubheader>,
        ...checks.filter((c) => c.layer === layer).map((c) => (
          <MenuItem key={c.key} disabled={full} onClick={() => onPick(c)}>{c.label}</MenuItem>
        )),
      ])}
    </Menu>
  );
}
