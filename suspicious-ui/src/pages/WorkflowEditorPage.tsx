import { Alert, Container, LinearProgress, Link as MuiLink } from "@mui/material";
import { Link, useParams } from "react-router";

import WorkflowEditor from "@/features/workflows/components/WorkflowEditor";
import { useBlocks, useWorkflowDetail } from "@/features/workflows/hooks";

const isNotFound = (error: unknown) => (error as { response?: { status?: number } })?.response?.status === 404;

export default function WorkflowEditorPage() {
  const id = Number(useParams().id);
  const detail = useWorkflowDetail(id);
  const blocks = useBlocks();

  return (
    <Container maxWidth="xl" sx={{ py: 3 }}>
      {Number.isFinite(id) && (detail.isLoading || blocks.isLoading) && <LinearProgress aria-label="Loading the workflow" />}
      {!Number.isFinite(id) && (
        <Alert severity="error" action={<MuiLink component={Link} to="/workflows">Back to the workflows</MuiLink>}>
          Workflow not found
        </Alert>
      )}
      {detail.isError && (
        <Alert severity="error" action={<MuiLink component={Link} to="/workflows">Back to the workflows</MuiLink>}>
          {isNotFound(detail.error) ? "Workflow not found" : "Could not load the workflow"}
        </Alert>
      )}
      {blocks.isError && !detail.isError && <Alert severity="error">Could not load the list of checks.</Alert>}
      {detail.data && blocks.data && <WorkflowEditor key={detail.data.id} detail={detail.data} catalog={blocks.data} />}
    </Container>
  );
}
