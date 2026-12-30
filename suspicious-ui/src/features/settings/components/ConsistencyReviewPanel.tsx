import * as React from "react";
import { Alert, Box, Button, Chip, CircularProgress, Link, Stack, ToggleButton, ToggleButtonGroup, Typography } from "@mui/material";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link as RouterLink } from "react-router";

import {
  listConsistencyReview, markConsistencyReview,
  type ConsistencyReviewList, type ConsistencyReviewRow, type ConsistencyVerdict,
} from "@/features/settings/api";
import { EmptyList } from "@/features/settings/components/cards";
import { fmtDate } from "@/shared/lib/scoreUtils";

const KEY = ["settings", "consistency-review"];
const WINDOWS = [7, 28, 90];
const LABEL: Record<ConsistencyVerdict, string> = { false_alarm: "a false alarm", confirmed: "confirmed" };

function plural(n: number, one: string, many: string) {
  return `${n} ${n === 1 ? one : many}`;
}

function Row({ row, busy, onMark }: { row: ConsistencyReviewRow; busy: boolean; onMark: (caseId: number, verdict: ConsistencyVerdict | null) => void }) {
  const mark = row.review;
  return (
    <Stack component="li" spacing={0.75} sx={{ py: 1.25, borderTop: 1, borderColor: "divider" }}>
      <Stack direction="row" spacing={1} useFlexGap sx={{ alignItems: "baseline", flexWrap: "wrap" }}>
        <Typography sx={{ fontWeight: 600, overflowWrap: "anywhere" }}>{row.subject || "(no subject)"}</Typography>
        <Typography variant="body2" color="text.secondary" sx={{ overflowWrap: "anywhere" }}>{row.sender}</Typography>
        <Box sx={{ flex: 1 }} />
        <Typography variant="caption" color="text.secondary">{fmtDate(row.created)}</Typography>
        <Chip size="small" variant="outlined" label={`${row.points} points`} />
        <Link component={RouterLink} to={`/investigation?open=${row.case_id}`} variant="body2" aria-label={`Open case ${row.case_id}`}>
          Case {row.case_id}
        </Link>
      </Stack>

      <Box component="ul" sx={{ m: 0, pl: 2.5 }}>
        {row.facts.map((f) => (
          <li key={f.key}>
            <Typography variant="body2">
              <Box component="span" sx={{ fontFamily: "monospace" }}>{f.key}</Box> ({f.points}): {f.reason}
            </Typography>
          </li>
        ))}
        {row.facts.length === 0 ? <Typography variant="body2" color="text.secondary">The recorded report could not be read.</Typography> : null}
      </Box>

      <Stack direction="row" spacing={1} useFlexGap sx={{ alignItems: "center", flexWrap: "wrap" }}>
        {mark ? (
          <>
            <Typography variant="body2" color="text.secondary">
              Marked {LABEL[mark.verdict]}{mark.reviewer ? ` by ${mark.reviewer}` : ""}.
            </Typography>
            <Button size="small" disabled={busy} onClick={() => onMark(row.case_id, null)} sx={{ textTransform: "none" }}>Clear</Button>
          </>
        ) : (
          <>
            <Button size="small" variant="outlined" disabled={busy} onClick={() => onMark(row.case_id, "false_alarm")} sx={{ textTransform: "none" }}>False alarm</Button>
            <Button size="small" variant="outlined" disabled={busy} onClick={() => onMark(row.case_id, "confirmed")} sx={{ textTransform: "none" }}>Confirmed</Button>
          </>
        )}
      </Stack>
    </Stack>
  );
}

export function ConsistencyReviewPanel() {
  const qc = useQueryClient();
  const [days, setDays] = React.useState(28);
  const list = useQuery<ConsistencyReviewList>({ queryKey: [...KEY, days], queryFn: () => listConsistencyReview(days), retry: false });
  const mark = useMutation({
    mutationFn: ({ caseId, verdict }: { caseId: number; verdict: ConsistencyVerdict | null }) => markConsistencyReview(caseId, verdict),
    onSuccess: () => qc.invalidateQueries({ queryKey: KEY }),
  });
  const counts = list.data?.counts;

  return (
    <Stack spacing={2}>
      <Typography variant="body2" color="text.secondary">
        The facts the Mail consistency connector recorded about whether a sender fits the conversation. They never change a
        verdict. Mark each case a false alarm or confirmed: the share of false alarms decides whether any check may count.
      </Typography>

      <ToggleButtonGroup size="small" exclusive value={days} onChange={(_, v: number | null) => v && setDays(v)} aria-label="Window">
        {WINDOWS.map((d) => <ToggleButton key={d} value={d} aria-label={`${d} days`} sx={{ textTransform: "none" }}>{d} days</ToggleButton>)}
      </ToggleButtonGroup>

      {list.isLoading ? <CircularProgress size={18} /> : null}
      {list.isError ? <Alert severity="warning">Could not load the recorded facts.</Alert> : null}
      {mark.isError ? <Alert severity="warning" sx={{ py: 0.5 }}>Could not save the mark.</Alert> : null}

      {counts ? (
        <Typography role="status" variant="body2" sx={{ fontWeight: 600 }}>
          {plural(counts.total, "mail", "mails")} with facts in {list.data?.days} days: {plural(counts.false_alarm, "false alarm", "false alarms")},{" "}
          {counts.confirmed} confirmed, {counts.unreviewed} not reviewed.
        </Typography>
      ) : null}

      {list.data && list.data.results.length === 0 ? (
        <EmptyList message="No facts recorded in this window. They appear once the Mail consistency connector is enabled and a reported mail raises one." />
      ) : null}
      {list.data?.truncated ? <Alert severity="info" sx={{ py: 0.5 }}>Only the newest 200 cases are listed; the counts cover them all.</Alert> : null}

      <Box component="ul" sx={{ listStyle: "none", m: 0, p: 0 }}>
        {(list.data?.results ?? []).map((row) => (
          <Row key={row.case_id} row={row} busy={mark.isPending} onMark={(caseId, verdict) => mark.mutate({ caseId, verdict })} />
        ))}
      </Box>
    </Stack>
  );
}
