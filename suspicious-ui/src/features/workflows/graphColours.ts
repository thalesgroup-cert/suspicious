import type { Theme } from "@mui/material/styles";

import { ensureContrast, flatten } from "@/shared/lib/contrast";

/** The graph's colours, from the theme: lines on the canvas and boxes on the minimap stay 3:1 or better. */
export function graphColours(theme: Theme) {
  const { background, text } = theme.palette;
  const visible = (on: string) => ensureContrast(flatten(text.secondary, on), on, 3);
  const canvas = flatten(background.default, background.paper);
  const map = flatten(background.paper, canvas);
  return { canvas, map, line: visible(canvas), box: visible(map) };
}
