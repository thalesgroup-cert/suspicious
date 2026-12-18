import { Handle, Position, type Node, type NodeProps } from "@xyflow/react";
import { Box, Chip, Typography } from "@mui/material";

import type { BlockData } from "../flow";

/** One block: its label as plain text, a target handle on the left, one source handle on the right for each way out. */
export default function BlockNode({ data, selected }: NodeProps<Node<BlockData>>) {
  return (
    <Box
      sx={{
        width: 220, bgcolor: "background.paper", color: "text.primary", borderRadius: 1, overflow: "visible",
        border: 2, borderColor: data.problems ? "error.main" : selected ? "primary.main" : "divider",
        boxShadow: selected ? 3 : 0, position: "relative",
      }}
    >
      {data.kind !== "start" && <Handle type="target" position={Position.Left} aria-label="Incoming" />}
      <Box sx={{ px: 1.25, height: 40, display: "flex", alignItems: "center", gap: 0.75 }}>
        <Typography variant="body2" sx={{ fontWeight: 650, flexGrow: 1, minWidth: 0, overflowWrap: "anywhere" }} noWrap>
          {data.label}
        </Typography>
        {data.required && <Chip size="small" label="Required" />}
        {data.problems > 0 && <Chip size="small" color="error" label={`${data.problems} ${data.problems === 1 ? "problem" : "problems"}`} />}
      </Box>
      {data.ways.map((way, n) => (
        <Box key={way} sx={{ height: 22, px: 1.25, display: "flex", justifyContent: "flex-end", alignItems: "center" }}>
          <Typography variant="caption" color="text.secondary">{way}</Typography>
          <Handle type="source" id={way} position={Position.Right} aria-label={`Way ${way}`}
            style={{ top: 40 + 22 * n + 11 }} />
        </Box>
      ))}
    </Box>
  );
}
