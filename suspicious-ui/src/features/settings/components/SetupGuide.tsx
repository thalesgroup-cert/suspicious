import ExpandMoreOutlined from "@mui/icons-material/ExpandMoreOutlined";
import { Accordion, AccordionDetails, AccordionSummary, Box, Typography } from "@mui/material";
import type { ReactNode } from "react";

// ponytail: only what connectors/contrib/*/SETUP.md uses (## headings, "- " lists, ``` fences,
// `code`, **bold**). Use a markdown library if a guide ever needs more.
function inline(text: string): ReactNode[] {
  return text.split(/(`[^`]+`|\*\*[^*]+\*\*)/).map((part, i) => {
    if (part.startsWith("`")) return <Box key={i} component="code" sx={{ overflowWrap: "anywhere" }}>{part.slice(1, -1)}</Box>;
    if (part.startsWith("**")) return <strong key={i}>{part.slice(2, -2)}</strong>;
    return part;
  });
}

function blocks(source: string): ReactNode[] {
  // Odd chunks sit between fences: code, shown as it is.
  return source.split(/^```.*$\n?/m).flatMap((chunk, c) => {
    if (c % 2) {
      return [
        <Box key={c} component="pre" tabIndex={0} sx={{ m: 0, p: 1, overflowX: "auto", bgcolor: "action.hover", borderRadius: 1 }}>
          {chunk.replace(/\n$/, "")}
        </Box>,
      ];
    }
    return chunk.split(/\n{2,}|\n(?=## )|(?<=^## .*)\n/m).map((raw, i) => {
      const block = raw.trim();
      const key = `${c}-${i}`;
      if (!block) return null;
      if (block.startsWith("## ")) return <Typography key={key} variant="subtitle2" component="h4">{block.slice(3)}</Typography>;
      if (block.startsWith("- ")) {
        return (
          <Box key={key} component="ul" sx={{ m: 0, pl: 2.5 }}>
            {block.slice(2).split("\n- ").map((item, n) => <Typography key={n} component="li" variant="body2">{inline(item)}</Typography>)}
          </Box>
        );
      }
      return <Typography key={key} variant="body2">{inline(block)}</Typography>;
    });
  });
}

export function SetupGuide({ text, open }: { text: string; open: boolean }) {
  if (!text) return null;
  return (
    <Accordion defaultExpanded={open} disableGutters variant="outlined">
      <AccordionSummary expandIcon={<ExpandMoreOutlined />}>Setup guide</AccordionSummary>
      <AccordionDetails sx={{ display: "flex", flexDirection: "column", gap: 1 }}>{blocks(text)}</AccordionDetails>
    </Accordion>
  );
}
