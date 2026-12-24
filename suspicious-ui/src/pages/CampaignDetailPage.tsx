import { useQuery } from "@tanstack/react-query";
import {
  Alert, Box, Button, CircularProgress, Container, Link, Stack, Table, TableBody, TableCell, TableContainer, TableHead,
  TableRow, Typography, useMediaQuery,
} from "@mui/material";
import { useTheme } from "@mui/material/styles";
import { Link as RouterLink, useParams } from "react-router";

import { getMe } from "@/api/auth";
import { can } from "@/api/permissions";
import { getCampaignDetail, type CampaignMemberRow } from "@/features/campaigns/api";
import { formatSeen } from "@/features/campaigns/utils";

const REFRESH_MS = 30_000;

const isNotFound = (error: unknown) => (error as { response?: { status?: number } } | null)?.response?.status === 404;

const plural = (n: number, word: string) => `${n.toLocaleString()} ${word}${n === 1 ? "" : "s"}`;

function CaseNumber({ id, linked }: { id: number; linked: boolean }) {
  return linked ? (
    <Link component={RouterLink} to={`/investigation?open=${id}`}>{`#${id}`}</Link>
  ) : (
    <>{`#${id}`}</>
  );
}

function Members({ members, linked }: { members: CampaignMemberRow[]; linked: boolean }) {
  const theme = useTheme();
  const phone = useMediaQuery(theme.breakpoints.down("sm"), { noSsr: true });

  if (phone) {
    return (
      <Stack component="ul" spacing={1.5} sx={{ m: 0, p: 0, listStyle: "none" }}>
        {members.map((m) => (
          <Box component="li" key={m.case_id} sx={{ border: "1px solid", borderColor: "divider", borderRadius: 2, p: 1.5 }}>
            <Typography variant="body2" sx={{ fontWeight: 600, overflowWrap: "anywhere" }}>{m.subject || "—"}</Typography>
            <Typography variant="body2"><CaseNumber id={m.case_id} linked={linked} /> · {m.verdict ?? "Not finished"} · {m.status}</Typography>
            <Typography variant="body2" color="text.secondary">Joined {formatSeen(m.joined_at)}</Typography>
          </Box>
        ))}
      </Stack>
    );
  }

  return (
    <TableContainer>
      <Table size="small" aria-label="Mails in this campaign">
        <TableHead>
          <TableRow>
            {["Joined", "Case", "Subject", "Verdict", "Status"].map((h) => <TableCell key={h}>{h}</TableCell>)}
          </TableRow>
        </TableHead>
        <TableBody>
          {members.map((m) => (
            <TableRow key={m.case_id}>
              <TableCell sx={{ whiteSpace: "nowrap" }}>{formatSeen(m.joined_at)}</TableCell>
              <TableCell><CaseNumber id={m.case_id} linked={linked} /></TableCell>
              <TableCell sx={{ overflowWrap: "anywhere" }}>{m.subject || "—"}</TableCell>
              <TableCell>{m.verdict ?? "Not finished"}</TableCell>
              <TableCell sx={{ whiteSpace: "nowrap" }}>{m.status}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </TableContainer>
  );
}

export default function CampaignDetailPage() {
  const { ref = "" } = useParams();
  const me = useQuery({ queryKey: ["me"], queryFn: getMe, retry: false });
  // refetchIntervalInBackground stays off: a hidden tab does not poll.
  const query = useQuery({
    queryKey: ["campaigns", "detail", ref],
    queryFn: () => getCampaignDetail(ref),
    retry: false,
    refetchInterval: (q) => (isNotFound(q.state.error) ? false : REFRESH_MS),
  });
  const campaign = query.data;
  const notFound = isNotFound(query.error);
  // in UTC, like every other time on the page
  const updated = query.dataUpdatedAt ? formatSeen(new Date(query.dataUpdatedAt).toISOString()) : "";
  const shownRows = campaign?.members.length ?? 0;
  const inScope = campaign ? campaign.members_total - campaign.outside_scope : 0;

  return (
    <Container maxWidth="xl" sx={{ py: 2.5 }}>
      <Link component={RouterLink} to="/campaigns" variant="body2">Campaigns</Link>

      {query.isPending ? <Box sx={{ py: 6, textAlign: "center" }}><CircularProgress aria-label="Loading the campaign" /></Box> : null}
      {notFound ? <Alert severity="info" sx={{ mt: 2 }}>Campaign not found.</Alert> : null}
      {query.isError && !notFound && !campaign ? <Alert severity="warning" sx={{ mt: 2 }}>Could not load the campaign.</Alert> : null}

      {campaign && !notFound ? (
        <Stack spacing={2} sx={{ mt: 1 }}>
          <Stack direction={{ xs: "column", sm: "row" }} spacing={1} sx={{ justifyContent: "space-between", alignItems: { sm: "flex-end" } }}>
            <Box sx={{ minWidth: 0 }}>
              <Typography variant="pageTitle" component="h1" sx={{ overflowWrap: "anywhere" }}>
                {campaign.title || `Campaign ${campaign.ref}`}
              </Typography>
              <Typography variant="body2" color="text.secondary">{`Campaign ${campaign.ref}`}</Typography>
              <Typography variant="body2">
                {plural(campaign.members_total, "mail")} · {campaign.dangerous.toLocaleString()} dangerous
                {campaign.first_joined && campaign.last_joined
                  ? ` · first joined ${formatSeen(campaign.first_joined)} · last ${formatSeen(campaign.last_joined)}`
                  : ""}
              </Typography>
              {campaign.thehive_url ? (
                <Link href={campaign.thehive_url} target="_blank" rel="noopener noreferrer" variant="body2">Open in TheHive</Link>
              ) : null}
            </Box>
            <Stack direction="row" spacing={1} sx={{ alignItems: "center" }}>
              <Typography variant="caption" color="text.secondary">{`Updated ${updated}`}</Typography>
              <Button size="small" variant="outlined" onClick={() => query.refetch()}>Refresh</Button>
            </Stack>
          </Stack>

          {query.isError ? <Alert severity="warning">{`Could not refresh. Showing data from ${updated}.`}</Alert> : null}
          {campaign.outside_scope > 0 ? (
            <Alert severity="info">
              {`${plural(campaign.outside_scope, "mail")} ${campaign.outside_scope === 1 ? "is" : "are"} outside your scope and not listed.`}
            </Alert>
          ) : null}
          {shownRows < inScope ? (
            <Typography variant="caption" color="text.secondary">
              {`Showing the ${shownRows.toLocaleString()} most recent of ${inScope.toLocaleString()} mails.`}
            </Typography>
          ) : null}

          {shownRows ? (
            <Members members={campaign.members} linked={can(me.data, "investigate")} />
          ) : (
            <Typography variant="body2" color="text.secondary">No mails to list.</Typography>
          )}
        </Stack>
      ) : null}
    </Container>
  );
}
