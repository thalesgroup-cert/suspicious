import * as React from "react";
import { Alert, Box, Button, Container, LinearProgress, Stack, Typography } from "@mui/material";
import { Link as RouterLink } from "react-router";

import ImportDialog from "@/features/workflows/components/ImportDialog";
import NewWorkflowDialog from "@/features/workflows/components/NewWorkflowDialog";
import WorkflowList from "@/features/workflows/components/WorkflowList";
import { useWorkflows } from "@/features/workflows/hooks";

const MODE_TEXT: Record<string, string> = {
  compare: "Compare mode is on: the running workflow is tried beside today's analysis and changes no verdict.",
  off: "Compare mode is off: nothing runs.",
};

export default function WorkflowsPage() {
  const query = useWorkflows();
  const [creating, setCreating] = React.useState(false);
  const [importing, setImporting] = React.useState(false);

  return (
    <Container maxWidth="lg" sx={{ py: 3 }}>
      <Stack direction="row" sx={{ mb: 1, alignItems: "center", justifyContent: "space-between" }}>
        <Typography variant="h4" component="h1">Workflows</Typography>
        <Stack direction="row" spacing={1}>
          <Button component={RouterLink} to="/workflows/yara">YARA rules</Button>
          <Button variant="outlined" onClick={() => setImporting(true)} disabled={!query.data}>Import</Button>
          <Button variant="contained" onClick={() => setCreating(true)} disabled={!query.data}>New workflow</Button>
        </Stack>
      </Stack>
      {query.data && (
        <Typography color="text.secondary" sx={{ mb: 2 }}>{MODE_TEXT[query.data.mode] ?? MODE_TEXT.off}</Typography>
      )}
      {query.isLoading && <LinearProgress aria-label="Loading workflows" />}
      {query.isError && <Alert severity="error">Could not load the workflows.</Alert>}
      {query.data && <Box><WorkflowList workflows={query.data.workflows} /></Box>}
      {query.data && (
        <NewWorkflowDialog open={creating} workflows={query.data.workflows} onClose={() => setCreating(false)} />
      )}
      {importing && <ImportDialog open onClose={() => setImporting(false)} />}
    </Container>
  );
}
