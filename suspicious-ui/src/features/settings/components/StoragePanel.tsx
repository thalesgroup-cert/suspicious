import { Alert, Box, Button, CircularProgress, Stack, Table, TableBody, TableCell, TableContainer, TableHead, TableRow, Typography } from "@mui/material";
import { useMutation, useQuery } from "@tanstack/react-query";

import { fetchStorage, testStorage, type StorageResult } from "@/features/settings/api";
import { InnerCard } from "@/features/settings/components/cards";
import { StorageForm } from "@/features/settings/components/StorageForm";

const LABELS: Record<StorageResult["result"], string> = {
  ok: "OK", failed: "Failed", missing: "Not created yet", skipped: "Not tested",
};
const COLORS: Record<StorageResult["result"], string> = {
  ok: "success.main", missing: "text.secondary", failed: "error.main", skipped: "text.secondary",
};

const SIGN_IN: Record<string, string> = {
  keys: "Stored access keys", platform: "Platform identity", adc: "Platform identity",
  service_account: "Service account key", anonymous: "Anonymous",
};

const reason = (error: unknown) => (error as { response?: { data?: { error?: string } } } | null)?.response?.data?.error;

function summary(rows: StorageResult[]) {
  const counts = (Object.keys(LABELS) as StorageResult["result"][])
    .map((result) => [result, rows.filter((row) => row.result === result).length] as const)
    .filter(([, count]) => count > 0)
    .map(([result, count]) => `${count} ${result === "ok" ? "OK" : LABELS[result].toLowerCase()}`);
  return `Test finished: ${counts.join(", ")}`;
}

export function StoragePanel() {
  const shown = useQuery({ queryKey: ["settings", "storage"], queryFn: fetchStorage });
  const test = useMutation({ mutationFn: testStorage });

  if (shown.isPending) return <CircularProgress aria-label="Loading storage settings" />;
  if (shown.isError) return <Alert severity="error">{reason(shown.error) ?? "The storage settings could not be read."}</Alert>;

  const info = shown.data;
  const facts: [string, string][] = [
    ["Provider", info.provider],
    ["Sign-in", SIGN_IN[info.sign_in] ?? info.sign_in],
    ["Universe domain", info.universe_domain],
    ["Endpoint", info.endpoint],
    ["Public address", info.public_address],
    ["Region", info.region],
    ["TLS to the store", info.endpoint ? (info.secure ? "Yes" : "No") : ""],
  ];
  const results = new Map(test.data?.buckets.map((row) => [row.purpose, row]));

  return (
    <Stack spacing={2}>
      <InnerCard sx={{ p: 2 }}>
        <Stack component="dl" spacing={0.5} sx={{ m: 0 }}>
          {facts.filter(([, value]) => value).map(([label, value]) => (
            <Stack key={label} direction="row" spacing={2}>
              <Typography component="dt" variant="body2" color="text.secondary" sx={{ width: 140, flexShrink: 0 }}>{label}</Typography>
              <Typography component="dd" variant="body2" sx={{ m: 0, overflowWrap: "anywhere" }}>{value}</Typography>
            </Stack>
          ))}
        </Stack>
        <Typography variant="body2" color="text.secondary" sx={{ mt: 1.5 }}>
          {info.form ? "Change it below." : "Only a superuser can change it."}
        </Typography>
      </InnerCard>

      <Stack spacing={1} sx={{ alignItems: "flex-start" }}>
        <Button variant="contained" onClick={() => test.mutate()} disabled={test.isPending}>
          {test.isPending ? "Testing…" : "Test"}
        </Button>
        <Typography variant="body2" color="text.secondary">
          Writes, reads and deletes a small file in each bucket. It runs from the server, so it does not check that
          browsers can reach the public address.
        </Typography>
        {test.isError && <Alert severity="error">The test did not finish. Try again.</Alert>}
        {test.data?.error && <Alert severity="error">{test.data.error}</Alert>}
        {/* always there, so that a screen reader hears it change */}
        <Typography role="status" variant="body2">
          {test.data && test.data.buckets.length > 0 ? summary(test.data.buckets) : ""}
        </Typography>
      </Stack>

      <TableContainer>
        <Table size="small" aria-label="Buckets" sx={{ "& .MuiTableCell-root": { px: { xs: 1, sm: 2 } } }}>
          <TableHead>
            <TableRow>
              <TableCell>Purpose</TableCell>
              <TableCell>Bucket</TableCell>
              <TableCell>Result</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {info.buckets.map((bucket) => {
              const row = results.get(bucket.purpose);
              return (
                <TableRow key={bucket.purpose}>
                  <TableCell>{bucket.purpose}</TableCell>
                  <TableCell>
                    {/* the width keeps names breaking at their hyphens; "anywhere" is for names without one */}
                    <Box sx={{ minWidth: "12ch", overflowWrap: "anywhere" }}>{bucket.name}</Box>
                  </TableCell>
                  <TableCell sx={{ color: row && COLORS[row.result] }}>
                    {row && (row.detail ? `${LABELS[row.result]}: ${row.detail}` : LABELS[row.result])}
                  </TableCell>
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
      </TableContainer>

      {info.form && <StorageForm saved={info.form} />}
    </Stack>
  );
}
