import AltRouteIcon from "@mui/icons-material/AltRoute";
import FactCheckOutlinedIcon from "@mui/icons-material/FactCheckOutlined";
import FlagOutlinedIcon from "@mui/icons-material/FlagOutlined";
import PlayArrowOutlinedIcon from "@mui/icons-material/PlayArrowOutlined";

import type { BlockData } from "../flow";

/** The icon of a kind of step, the same in the list and on the graph. */
export default function KindIcon({ kind, fontSize = "small" }: { kind: BlockData["kind"]; fontSize?: "small" | "inherit" }) {
  const Icon = { start: PlayArrowOutlinedIcon, end: FlagOutlinedIcon, check: FactCheckOutlinedIcon, decision: AltRouteIcon }[kind];
  return <Icon fontSize={fontSize} aria-hidden color="action" />;
}
