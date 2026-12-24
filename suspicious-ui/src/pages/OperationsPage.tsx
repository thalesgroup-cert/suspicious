import {
  Alert, Chip, Container, Link, LinearProgress, Paper, Stack, Table, TableBody, TableCell, TableContainer,
  TableHead, TableRow, Typography,
} from "@mui/material";
import { useQuery } from "@tanstack/react-query";
import { Link as RouterLink } from "react-router";

import { fmtDateTime } from "@/shared/lib/scoreUtils";
import { getAnalyzerHealth, type AnalyzerHealth } from "@/features/operations/api";
import { ageText, failureTone, percent } from "@/features/operations/health";

const REFRESH_MS = 60_000;
const when = (iso: string | null) => (iso ? fmtDateTime(iso) : "never");

function Rate({ jobs, failed, timedOut }: { jobs: number; failed: number; timedOut: number }) {
  if (jobs === 0) return <Typography variant="body2" color="text.secondary">no jobs</Typography>;
  // A job given up on says more about the engine than the analyzer: it gets its own chip, not "failing".
  const errors = failed - timedOut;
  const tone = failureTone(jobs, errors);
  return (
    <Stack direction="row" spacing={1} sx={{ alignItems: "center" }}>
      <Typography variant="body2">{`${failed} / ${jobs}`}</Typography>
      {tone === "warning" || tone === "error" ? (
        <Chip size="small" color={tone} label={`${percent(jobs, errors)} failing`} />
      ) : null}
      {timedOut > 0 ? <Chip size="small" variant="outlined" color="warning" label={`${timedOut} timed out`} /> : null}
    </Stack>
  );
}

function Row({ a, now }: { a: AnalyzerHealth; now: string }) {
  return (
    <TableRow>
      <TableCell component="th" scope="row">
        <Stack direction="row" spacing={1} sx={{ alignItems: "center" }}>
          <span>{a.name}</span>
          {a.is_active ? null : <Chip size="small" variant="outlined" label="Off" />}
        </Stack>
      </TableCell>
      <TableCell>{a.source}</TableCell>
      <TableCell><Rate jobs={a.jobs_24h} failed={a.failed_24h} timedOut={a.timed_out_24h} /></TableCell>
      <TableCell><Rate jobs={a.jobs_7d} failed={a.failed_7d} timedOut={a.timed_out_7d} /></TableCell>
      <TableCell>
        {a.pending === 0 ? "none" : `${a.pending} pending${a.oldest_pending_at ? `, oldest ${ageText(a.oldest_pending_at, now)}` : ""}`}
      </TableCell>
      <TableCell>{when(a.last_success_at)}</TableCell>
      <TableCell>{when(a.last_failure_at)}</TableCell>
    </TableRow>
  );
}

export default function OperationsPage() {
  const query = useQuery({
    queryKey: ["operations", "analyzers"],
    queryFn: getAnalyzerHealth,
    retry: false,
    refetchInterval: REFRESH_MS,
  });
  const data = query.data;

  return (
    <Container maxWidth="lg" sx={{ py: 3 }}>
      <Typography variant="h4" component="h1">Operations</Typography>
      <Typography color="text.secondary" sx={{ mb: 2 }}>
        How each analyzer is doing, from the jobs recorded per case. Refreshes every minute
        {data ? `; updated ${fmtDateTime(data.generated_at)}` : ""}.
      </Typography>
      {query.isLoading && <LinearProgress aria-label="Loading analyzer health" />}
      {query.isError && <Alert severity="error">Could not load the analyzer health.</Alert>}
      {data && (
        <>
          {data.analyzers.length === 0 ? (
            <Typography color="text.secondary" sx={{ mb: 3 }}>No analyzers are configured.</Typography>
          ) : null}
          <TableContainer component={Paper} variant="outlined" sx={{ mb: 3 }} hidden={data.analyzers.length === 0}>
            <Table size="small" aria-label="Analyzer health">
              <TableHead>
                <TableRow>
                  <TableCell>Analyzer</TableCell>
                  <TableCell>Source</TableCell>
                  <TableCell>Failed / jobs, 24 hours</TableCell>
                  <TableCell>Failed / jobs, 7 days</TableCell>
                  <TableCell>Pending</TableCell>
                  <TableCell>Last success</TableCell>
                  <TableCell>Last failure</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {data.analyzers.map((a) => <Row key={a.id} a={a} now={data.generated_at} />)}
              </TableBody>
            </Table>
          </TableContainer>

          <Typography variant="h6" component="h2" sx={{ mb: 1 }}>Latest failed analyses</Typography>
          <Typography variant="body2" color="text.secondary" sx={{ mb: 1 }}>
            "Gave up waiting" means no answer came within the engine's time limit. Many at once usually points at the engine.
          </Typography>
          {data.failures.length === 0 ? (
            <Typography color="text.secondary">No failed analyses in the last 7 days.</Typography>
          ) : (
            <TableContainer component={Paper} variant="outlined">
              <Table size="small" aria-label="Latest failed analyses">
                <TableHead>
                  <TableRow>
                    <TableCell>Case</TableCell><TableCell>Analyzer</TableCell><TableCell>Why</TableCell><TableCell>Failed at</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {data.failures.map((f, i) => (
                    <TableRow key={`${f.case_id}-${f.analyzer}-${i}`}>
                      <TableCell>
                        <Link component={RouterLink} to={`/investigation?open=${f.case_id}`} aria-label={`Open case ${f.case_id}`}>
                          {f.case_id}
                        </Link>
                      </TableCell>
                      <TableCell>{f.analyzer}</TableCell>
                      <TableCell>{f.timed_out ? "Gave up waiting" : "Error"}</TableCell>
                      <TableCell>{when(f.completed_at)}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </TableContainer>
          )}
        </>
      )}
    </Container>
  );
}
