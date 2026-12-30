import { BaseEdge, EdgeLabelRenderer, getBezierPath, type Edge, type EdgeProps } from "@xyflow/react";
import { IconButton } from "@mui/material";
import AddIcon from "@mui/icons-material/Add";

export type AddEdgeData = { add?: { name: string; open: (top: number, left: number) => void } };

/** An arrow with a "+" at its middle, to put a step on it. */
export default function AddEdge({ sourceX, sourceY, targetX, targetY, sourcePosition, targetPosition, style, markerEnd, data }: EdgeProps<Edge<AddEdgeData>>) {
  const [path, x, y] = getBezierPath({ sourceX, sourceY, targetX, targetY, sourcePosition, targetPosition });
  const add = data?.add;
  return (
    <>
      <BaseEdge path={path} style={style} markerEnd={markerEnd} />
      {add && (
        <EdgeLabelRenderer>
          <IconButton size="small" aria-label={add.name} title={add.name} className="nodrag nopan"
            onClick={(e) => { e.stopPropagation(); add.open(e.clientY, e.clientX); }}
            sx={{ position: "absolute", transform: `translate(-50%, -50%) translate(${x}px, ${y}px)`, pointerEvents: "all",
              p: 0.25, bgcolor: "background.paper", border: 1, borderColor: "divider", "&:hover": { bgcolor: "action.hover" } }}>
            <AddIcon sx={{ fontSize: 14 }} />
          </IconButton>
        </EdgeLabelRenderer>
      )}
    </>
  );
}
