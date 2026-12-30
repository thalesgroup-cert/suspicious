import { Chip, List, ListItem, ListItemButton, ListItemIcon, ListItemText } from "@mui/material";

import type { CheckInfo, Problem } from "../api";
import type { Definition } from "../model";
import { order } from "../model";
import { stepLabel } from "../steps";
import KindIcon from "./KindIcon";

type Props = {
  definition: Definition;
  checks: CheckInfo[];
  selected: string;
  problems: Problem[];
  onSelect: (id: string) => void;
};

/** The steps in flow order. Labels come from the workflow and the catalog: plain text only. */
export default function StepList({ definition, checks, selected, problems, onSelect }: Props) {
  return (
    <List aria-label="Steps" dense disablePadding>
      {order(definition).map((id) => {
        const block = definition.blocks[id];
        const issues = problems.filter((p) => p.block === id).length;
        const kind = block.type === "check" ? (checks.find((c) => c.key === block.check)?.description) : block.type === "decision" ? "Decision" : "";
        return (
          <ListItem key={id} disablePadding>
            <ListItemButton selected={id === selected} aria-current={id === selected ? "step" : undefined}
              onClick={() => onSelect(id)}>
              <ListItemIcon sx={{ minWidth: 32 }}><KindIcon kind={block.type} /></ListItemIcon>
              <ListItemText primary={stepLabel(id, block, checks)} secondary={kind || undefined} />
              {block.type === "check" && block.required && <Chip size="small" label="Required" sx={{ ml: 1 }} />}
              {issues > 0 && <Chip size="small" color="error" label={`${issues} ${issues === 1 ? "problem" : "problems"}`} sx={{ ml: 1 }}
                title={problems.filter((p) => p.block === id).map((p) => p.message).join("\n")} />}
            </ListItemButton>
          </ListItem>
        );
      })}
    </List>
  );
}
