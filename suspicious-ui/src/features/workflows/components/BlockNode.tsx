import { Handle, Position, type Node, type NodeProps } from "@xyflow/react";
import { Box, Chip, Typography } from "@mui/material";

import { WAY_COLOUR, type BlockData } from "../flow";
import KindIcon from "./KindIcon";

/** What a tried run did at this block, as one line. */
function traceNote(data: BlockData): string | null {
  if (data.skipped) return "Not reached";
  if (!data.trace) return null;
  const { trace } = data;
  if (data.kind === "check") return `${trace.status || trace.way}, ${trace.points} ${trace.points === 1 ? "point" : "points"}, ${trace.duration_ms} ms`;
  return data.kind === "decision" ? `Took: ${trace.way}` : null;
}

/** One block: its label as plain text, a target handle on the left, one source handle on the right for each way out. */
export default function BlockNode({ data, selected }: NodeProps<Node<BlockData>>) {
  const note = traceNote(data) ?? data.description ?? null;
  return (
    <Box
      sx={{
        width: 220, bgcolor: "background.paper", color: "text.primary", borderRadius: 1, overflow: "visible",
        border: 2, borderColor: data.problems ? "error.main" : selected ? "primary.main" : "divider",
        boxShadow: selected ? 3 : 0, position: "relative", opacity: data.skipped ? 0.5 : 1,
      }}
    >
      {data.kind !== "start" && <Handle type="target" position={Position.Left} aria-label="Incoming" />}
      <Box sx={{ px: 1.25, height: 40, display: "flex", alignItems: "center", gap: 0.75 }}>
        <KindIcon kind={data.kind} />
        <Box sx={{ flexGrow: 1, minWidth: 0 }}>
          <Typography variant="body2" title={data.label} sx={{ fontWeight: 650, overflowWrap: "anywhere" }} noWrap>{data.label}</Typography>
          {/* inside the fixed-height header: the handles of the ways are placed from its height */}
          {note && <Typography variant="caption" color="text.secondary" noWrap title={note} sx={{ display: "block", lineHeight: 1.2 }}>{note}</Typography>}
        </Box>
        {data.required && <Chip size="small" label="Required" />}
        {data.problems > 0 && <Chip size="small" color="error" label={`${data.problems} ${data.problems === 1 ? "problem" : "problems"}`} />}
      </Box>
      {data.ways.map((way, n) => (
        <Box key={way} sx={{ height: 22, px: 1.25, display: "flex", justifyContent: "flex-end", alignItems: "center" }}>
          <Typography variant="caption" color="text.secondary">{way}</Typography>
          <Handle type="source" id={way} position={Position.Right} aria-label={`Way ${way}`}
            style={{ top: 40 + 22 * n + 11, ...(data.kind === "check" && WAY_COLOUR[way] ? { background: WAY_COLOUR[way] } : {}) }} />
        </Box>
      ))}
    </Box>
  );
}
