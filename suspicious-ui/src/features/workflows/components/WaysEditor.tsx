import * as React from "react";
import { Button, Stack, TextField } from "@mui/material";

import type { CheckInfo } from "../api";
import type { Definition } from "../model";
import { targetOf, waysOf } from "../model";
import { stepLabel } from "../steps";
import AddMenu from "./AddMenu";

type Props = {
  definition: Definition;
  id: string;
  checks: CheckInfo[];
  readOnly: boolean;
  full: boolean;
  onGoTo: (way: string, to: string | null) => void;
  onAddCheck: (way: string, check: CheckInfo) => void;
  onAddDecision: (way: string) => void;
};

/** Where each way out of a step goes, and a way to put a new check on it. A way with no target ends the run. */
export default function WaysEditor({ definition, id, checks, readOnly, full, onGoTo, onAddCheck, onAddDecision }: Props) {
  const [menu, setMenu] = React.useState<{ top: number; left: number; way: string } | null>(null);
  const block = definition.blocks[id];
  const endId = Object.keys(definition.blocks).find((b) => definition.blocks[b].type === "end");
  const targets = Object.keys(definition.blocks).filter((b) => b !== id && definition.blocks[b].type !== "start" && b !== endId);

  return (
    <Stack spacing={2}>
      {waysOf(block).map((way) => {
        const to = targetOf(definition, id, way);
        return (
          <Stack key={way} direction="row" spacing={1} sx={{ alignItems: "center" }}>
            <TextField size="small" select label={`When ${way}, go to`} value={to === endId ? "" : (to ?? "")}
              disabled={readOnly} onChange={(e) => onGoTo(way, e.target.value || null)} sx={{ minWidth: 220 }}
              slotProps={{ select: { native: true }, inputLabel: { shrink: true } }}>
              <option value="">End</option>
              {targets.map((b) => <option key={b} value={b}>{stepLabel(b, definition.blocks[b], checks)}</option>)}
            </TextField>
            {!readOnly && (
              <Button size="small" disabled={full} onClick={(e) => {
                const at = e.currentTarget.getBoundingClientRect();
                setMenu({ top: at.bottom, left: at.left, way });
              }}>
                {`Add a check after ${way}`}
              </Button>
            )}
            {!readOnly && (
              <Button size="small" disabled={full} onClick={() => onAddDecision(way)}>
                {`Add a decision after ${way}`}
              </Button>
            )}
          </Stack>
        );
      })}
      <AddMenu anchor={menu} checks={checks} full={full} decision={false} onClose={() => setMenu(null)}
        onPick={(pick) => { if (menu && pick !== "decision") onAddCheck(menu.way, pick); setMenu(null); }} />
    </Stack>
  );
}
