import * as React from "react";
import { Button, FormControlLabel, Stack, Switch, TextField, Typography } from "@mui/material";

import type { CheckInfo } from "../api";
import type { Branch, Condition, Definition, Outputs } from "../model";
import { addBranch, earlierOutputs, nameFree, removeBranch, updateBlock, updateBranch } from "../model";

type Props = {
  definition: Definition;
  id: string;
  checks: CheckInfo[];
  operators: string[];
  overs: string[];
  joins: string[];
  readOnly: boolean;
  edit: (change: (d: Definition) => Definition, group?: string) => void;
};

const OPERATORS_BY_TYPE: Record<string, string[]> = {
  bool: ["is", "is_not"],
  int: ["is", "is_not", "at_least", "at_most"],
  str: ["is", "is_not", "contains"],
};

/** The name is edited as text and committed on blur, so passing through another branch's name never rewires a link. */
function BranchName({ way, free, disabled, onCommit }: {
  way: string; free: (name: string) => boolean; disabled: boolean; onCommit: (name: string) => void;
}) {
  const [text, setText] = React.useState(way);
  const [shown, setShown] = React.useState(way);
  if (shown !== way) { setShown(way); setText(way); }
  const refused = text !== way && !free(text);
  return (
    <TextField size="small" label="Branch name" value={text} disabled={disabled} error={refused}
      helperText={refused ? "Another branch already has this name" : undefined}
      slotProps={{ htmlInput: { maxLength: 60 } }} onChange={(e) => setText(e.target.value)}
      onBlur={() => { if (text !== way && free(text)) onCommit(text); }} />
  );
}

const emptyValue = (type: string): unknown => (type === "bool" ? false : type === "int" ? 0 : "");

/** The branches of a decision: each one joins its conditions with all or any, and each condition reads an earlier output. */
export default function DecisionSettings({ definition, id, checks, operators, overs, joins, readOnly, edit }: Props) {
  const block = definition.blocks[id];
  if (block.type !== "decision") return null;
  const outputs: Outputs = Object.fromEntries(checks.map((c) => [c.key, c.outputs]));
  const choices = earlierOutputs(definition, id, outputs);
  const typeOf = (c: Condition) =>
    choices.find((o) => o.block === c.block && o.output === c.output)?.type ??
    (typeof c.value === "boolean" ? "bool" : typeof c.value === "number" ? "int" : "str");

  const setConditions = (index: number, conditions: Condition[], group?: string) =>
    edit((d) => updateBranch(d, id, index, { conditions }), group);
  const patchCondition = (index: number, at: number, conditions: Condition[], patch: Partial<Condition>, group?: string) =>
    setConditions(index, conditions.map((c, i) => (i === at ? { ...c, ...patch } : c)), group);

  return (
    <Stack spacing={2}>
      <TextField size="small" label="Label" value={block.label ?? ""} disabled={readOnly}
        slotProps={{ htmlInput: { maxLength: 200 } }}
        onChange={(e) => edit((d) => updateBlock(d, id, { label: e.target.value || undefined }), `label:${id}`)} />
      {block.branches.map((branch: Branch, index) => (
        <Stack key={index} spacing={1} component="fieldset" aria-label={`Branch ${branch.way}`}
          sx={{ border: 1, borderColor: "divider", borderRadius: 1, p: 1.5, m: 0 }}>
          <Stack direction="row" spacing={1} sx={{ alignItems: "center" }}>
            <BranchName way={branch.way} disabled={readOnly} free={(n) => nameFree(definition, id, index, n)}
              onCommit={(n) => edit((d) => updateBranch(d, id, index, { way: n }))} />
            <TextField size="small" select label="Join" value={branch.join} disabled={readOnly}
              onChange={(e) => edit((d) => updateBranch(d, id, index, { join: e.target.value as Branch["join"] }))}
              slotProps={{ select: { native: true } }}>
              {joins.map((j) => <option key={j} value={j}>{j}</option>)}
            </TextField>
            {!readOnly && <Button color="error" size="small" onClick={() => edit((d) => removeBranch(d, id, index))}>Remove branch</Button>}
          </Stack>
          {branch.conditions.map((c, at) => {
            const known = choices.some((o) => o.block === c.block && o.output === c.output);
            const type = c.over === "count" ? "int" : typeOf(c);
            const ops = (OPERATORS_BY_TYPE[type] ?? OPERATORS_BY_TYPE.str).filter((o) => operators.includes(o));
            return (
              <Stack key={at} direction="row" spacing={1} sx={{ alignItems: "center", flexWrap: "wrap" }}>
                <TextField size="small" select label="Reads" value={`${c.block}.${c.output}`} disabled={readOnly}
                  slotProps={{ select: { native: true } }} sx={{ minWidth: 200 }}
                  onChange={(e) => {
                    const o = choices.find((x) => `${x.block}.${x.output}` === e.target.value);
                    if (!o) return;
                    const allowed = OPERATORS_BY_TYPE[o.type] ?? OPERATORS_BY_TYPE.str;
                    patchCondition(index, at, branch.conditions, {
                      block: o.block, output: o.output,
                      op: allowed.includes(c.op) ? c.op : allowed[0], value: emptyValue(o.type),
                    });
                  }}>
                  {!known && <option value={`${c.block}.${c.output}`}>{`${c.block}.${c.output} (missing)`}</option>}
                  {choices.map((o) => (
                    <option key={`${o.block}.${o.output}`} value={`${o.block}.${o.output}`}>{`${o.label} ${o.output}`}</option>
                  ))}
                </TextField>
                <TextField size="small" select label="Operator" value={c.op} disabled={readOnly}
                  slotProps={{ select: { native: true } }}
                  onChange={(e) => patchCondition(index, at, branch.conditions, { op: e.target.value })}>
                  {!ops.includes(c.op) && <option value={c.op}>{c.op}</option>}
                  {ops.map((o) => <option key={o} value={o}>{o}</option>)}
                </TextField>
                {type === "bool" ? (
                  <FormControlLabel label="Value" disabled={readOnly}
                    control={<Switch checked={c.value === true}
                      onChange={(e) => patchCondition(index, at, branch.conditions, { value: e.target.checked })} />} />
                ) : (
                  <TextField size="small" label="Value" disabled={readOnly}
                    type={type === "int" ? "number" : "text"} slotProps={type === "int" ? { htmlInput: { step: 1 } } : undefined} value={String(c.value ?? "")}
                    onChange={(e) => patchCondition(index, at, branch.conditions, {
                      value: type === "int" ? (e.target.value === "" ? 0 : Math.trunc(Number(e.target.value))) : e.target.value,
                    }, `value:${id}:${index}:${at}`)} />
                )}
                <TextField size="small" select label="Over several results" value={c.over ?? "any"} disabled={readOnly}
                  slotProps={{ select: { native: true } }}
                  onChange={(e) => {
                    const over = e.target.value;
                    const next = over === "count" ? "int" : typeOf({ ...c, over: undefined });
                    const allowed = OPERATORS_BY_TYPE[next] ?? OPERATORS_BY_TYPE.str;
                    const was = c.over === "count" ? "int" : typeOf(c);
                    patchCondition(index, at, branch.conditions, {
                      over: over === "any" ? undefined : over,
                      ...(was !== next ? { op: next === "int" && over === "count" ? "at_least" : allowed.includes(c.op) ? c.op : allowed[0], value: emptyValue(next) } : {}),
                    });
                  }}>
                  {overs.map((o) => <option key={o} value={o}>{o}</option>)}
                </TextField>
                {!readOnly && (
                  <Button size="small" color="error" aria-label={`Remove condition ${at + 1}`}
                    onClick={() => setConditions(index, branch.conditions.filter((_, i) => i !== at))}>Remove</Button>
                )}
              </Stack>
            );
          })}
          {branch.conditions.length === 0 && <Typography variant="body2" color="text.secondary">No conditions: this branch never matches.</Typography>}
          {!readOnly && (
            <Button size="small" sx={{ alignSelf: "flex-start" }} disabled={choices.length === 0}
              onClick={() => {
                const first = choices[0];
                setConditions(index, [...branch.conditions, {
                  block: first.block, output: first.output,
                  op: (OPERATORS_BY_TYPE[first.type] ?? OPERATORS_BY_TYPE.str)[0], value: emptyValue(first.type),
                }]);
              }}>Add condition</Button>
          )}
        </Stack>
      ))}
      {!readOnly && <Button sx={{ alignSelf: "flex-start" }} onClick={() => edit((d) => addBranch(d, id))}>Add branch</Button>}
    </Stack>
  );
}
