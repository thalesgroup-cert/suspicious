import { Button, FormControlLabel, Stack, Switch, TextField, Typography } from "@mui/material";

import type { BlocksCatalog } from "../api";
import type { Definition } from "../model";
import { addCheck, addDecision, removeBlock, setLink, startId, updateBlock, waysOf } from "../model";
import { stepLabel } from "../steps";
import DecisionSettings from "./DecisionSettings";
import WaysEditor from "./WaysEditor";

const PARTS: Record<string, string> = {
  subject: "Subject", sender: "Sender", body: "Body text", headers: "Headers", links: "Links",
};

type Props = {
  definition: Definition;
  id: string;
  catalog: BlocksCatalog;
  readOnly: boolean;
  edit: (change: (d: Definition) => Definition, group?: string) => void;
  select: (id: string) => void;
};

/** The settings of one step: for a check, its label, which check it is and whether it is required. */
export default function CheckSettings({ definition, id, catalog, readOnly, edit, select }: Props) {
  const { checks, max_blocks: maxBlocks } = catalog;
  const block = definition.blocks[id];
  const removable = block.type !== "start" && block.type !== "end";
  const layers = [...new Set(checks.map((c) => c.layer))];

  return (
    <Stack spacing={2} component="section" aria-label="Step settings">
      <Typography variant="h6" component="h2">{stepLabel(id, block, checks)}</Typography>
      {block.type === "check" && (
        <>
          <TextField size="small" label="Label" value={block.label ?? ""} disabled={readOnly}
            helperText={block.label ? undefined : `Defaults to ${checks.find((c) => c.key === block.check)?.label ?? block.check}`}
            slotProps={{ htmlInput: { maxLength: 200 } }}
            onChange={(e) => edit((d) => updateBlock(d, id, { label: e.target.value || undefined }), `label:${id}`)} />
          <TextField size="small" select label="Check" value={block.check} disabled={readOnly}
            onChange={(e) => edit((d) => updateBlock(d, id, { check: e.target.value }))}
            helperText={checks.find((c) => c.key === block.check)?.description}
            slotProps={{ select: { native: true } }}>
            {!checks.some((c) => c.key === block.check) && <option value={block.check}>{block.check}</option>}
            {layers.map((layer) => (
              <optgroup key={layer} label={layer}>
                {checks.filter((c) => c.layer === layer).map((c) => <option key={c.key} value={c.key}>{c.label}</option>)}
              </optgroup>
            ))}
          </TextField>
          {block.check === catalog.regex?.key && (
            <>
              <TextField size="small" select label="Search in" value={block.field ?? ""} disabled={readOnly}
                onChange={(e) => edit((d) => updateBlock(d, id, { field: e.target.value || undefined }))}
                slotProps={{ select: { native: true }, inputLabel: { shrink: true } }}>
                <option value="">Pick a part of the mail</option>
                {catalog.regex.fields.map((part) => <option key={part} value={part}>{PARTS[part] ?? part}</option>)}
              </TextField>
              <TextField size="small" label="Pattern" value={block.pattern ?? ""} disabled={readOnly}
                helperText="A regular expression. Upper and lower case are treated as the same."
                slotProps={{ htmlInput: { maxLength: catalog.regex.max_pattern, spellCheck: false } }}
                onChange={(e) => edit((d) => updateBlock(d, id, { pattern: e.target.value }), `pattern:${id}`)} />
            </>
          )}
          <FormControlLabel label="Required" disabled={readOnly}
            control={<Switch checked={!!block.required}
              onChange={(e) => edit((d) => updateBlock(d, id, { required: e.target.checked }))} />} />
        </>
      )}
      {block.type === "decision" && (
        <DecisionSettings definition={definition} id={id} checks={checks} operators={catalog.operators}
          overs={catalog.overs} joins={catalog.joins} readOnly={readOnly} edit={edit} />
      )}
      <WaysEditor definition={definition} id={id} checks={checks} readOnly={readOnly}
        full={Object.keys(definition.blocks).length >= maxBlocks}
        onGoTo={(way, to) => edit((d) => setLink(d, id, way, to))}
        onGoToAll={(to) => edit((d) => waysOf(block).reduce((acc, way) => setLink(acc, id, way, to), d))}
        onAddCheck={(way, check) => {
          const added = addCheck(definition, check.key, check.label, { id, way });
          edit(() => added.def);
          select(added.id);
        }}
        onAddDecision={(way) => {
          const added = addDecision(definition, { id, way });
          edit(() => added.def);
          select(added.id);
        }} />
      {removable && !readOnly && (
        <Button color="error" onClick={() => { edit((d) => removeBlock(d, id)); select(startId(definition) ?? ""); }}>Remove step</Button>
      )}
    </Stack>
  );
}
