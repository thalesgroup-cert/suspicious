import * as React from "react";
import { Alert, Box, Button, Chip, Stack, Typography } from "@mui/material";

import type { BlocksCatalog, WorkflowDetail } from "../api";
import { order } from "../model";
import { useDraft } from "../useDraft";
import CheckSettings from "./CheckSettings";
import NewWorkflowDialog from "./NewWorkflowDialog";
import StepList from "./StepList";
import { useWorkflows } from "../hooks";

type Props = { detail: WorkflowDetail; catalog: BlocksCatalog };

export default function WorkflowEditor({ detail, catalog }: Props) {
  const draft = useDraft(detail);
  const list = useWorkflows();
  const [selected, setSelected] = React.useState(() => order(draft.definition)[0] ?? "start");
  const [copying, setCopying] = React.useState(false);
  const current = draft.definition.blocks[selected] ? selected : "start";

  return (
    <Stack spacing={2}>
      <Stack direction="row" spacing={1} sx={{ alignItems: "center" }}>
        <Typography variant="h4" component="h1">{detail.name}</Typography>
        {detail.shipped && <Chip label="Shipped" />}
        {detail.running && <Chip color="success" label="Running" />}
        {draft.dirty && <Chip color="warning" label="Unsaved changes" />}
      </Stack>
      {detail.shipped && (
        <Alert severity="info" action={<Button color="inherit" onClick={() => setCopying(true)}>Copy to edit</Button>}>
          A shipped workflow is read only. Copy it to change it.
        </Alert>
      )}
      <Box sx={{ display: "grid", gridTemplateColumns: { xs: "1fr", md: "minmax(260px, 1fr) 2fr" }, gap: 3 }}>
        <StepList definition={draft.definition} checks={catalog.checks} selected={current} problems={detail.problems}
          onSelect={setSelected} />
        <CheckSettings definition={draft.definition} id={current} checks={catalog.checks} readOnly={detail.shipped}
          maxBlocks={catalog.max_blocks} edit={draft.edit} select={setSelected} />
      </Box>
      {list.data && (
        <NewWorkflowDialog open={copying} workflows={list.data.workflows} defaultCopyId={detail.id}
          onClose={() => setCopying(false)} />
      )}
    </Stack>
  );
}
