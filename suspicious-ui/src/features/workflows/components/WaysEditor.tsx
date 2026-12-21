import * as React from "react";
import { Button, Stack, TextField, Typography } from "@mui/material";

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
  onGoToAll: (to: string | null) => void;
  onAddCheck: (way: string, check: CheckInfo) => void;
  onAddDecision: (way: string) => void;
};

/** Where each way out of a step goes, and a way to put a new check on it. A way with no target ends the run. */
export default function WaysEditor({ definition, id, checks, readOnly, full, onGoTo, onGoToAll, onAddCheck, onAddDecision }: Props) {
  const [menu, setMenu] = React.useState<{ top: number; left: number; way: string } | null>(null);
  const block = definition.blocks[id];
  const endId = Object.keys(definition.blocks).find((b) => definition.blocks[b].type === "end");
  const [apart, setApart] = React.useState(false);
  const targets = Object.keys(definition.blocks).filter((b) => b !== id && definition.blocks[b].type !== "start" && b !== endId);

  const ways = waysOf(block);
  const goesTo = (way: string) => targetOf(definition, id, way) ?? endId ?? null;
  const same = block.type === "check" && new Set(ways.map(goesTo)).size === 1;
  const together = same && !apart;
  const where = (to: string | null) => (to && to !== endId ? stepLabel(to, definition.blocks[to], checks) : "End");
  const adders = (way: string) => (
    <>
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
    </>
  );
  const picker = (label: string, to: string | null, change: (to: string | null) => void) => (
    <TextField size="small" select label={label} value={to === endId ? "" : (to ?? "")}
      disabled={readOnly} onChange={(e) => change(e.target.value || null)} sx={{ minWidth: 220 }}
      slotProps={{ select: { native: true }, inputLabel: { shrink: true } }}>
      <option value="">End</option>
      {targets.map((b) => <option key={b} value={b}>{stepLabel(b, definition.blocks[b], checks)}</option>)}
    </TextField>
  );

  return (
    <Stack spacing={2}>
      {together ? (
        <>
          <Typography>{`All routes: ${where(goesTo("done"))}`}</Typography>
          <Stack direction="row" spacing={1} sx={{ alignItems: "center", flexWrap: "wrap" }}>
            {picker("Send all routes to", goesTo("done"), onGoToAll)}
            {!readOnly && <Button size="small" onClick={() => setApart(true)}>Set routes apart</Button>}
          </Stack>
          <Stack direction="row" spacing={1}>{adders("done")}</Stack>
        </>
      ) : ways.map((way) => (
        <Stack key={way} direction="row" spacing={1} sx={{ alignItems: "center" }}>
          {picker(`When ${way}, go to`, targetOf(definition, id, way), (to) => onGoTo(way, to))}
          {adders(way)}
        </Stack>
      ))}
      <AddMenu anchor={menu} checks={checks} full={full} decision={false} onClose={() => setMenu(null)}
        onPick={(pick) => { if (menu && pick !== "decision") onAddCheck(menu.way, pick); setMenu(null); }} />
    </Stack>
  );
}
