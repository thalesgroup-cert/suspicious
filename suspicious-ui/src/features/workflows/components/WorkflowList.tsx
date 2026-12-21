import * as React from "react";
import {
  Checkbox, Chip, FormControlLabel, Link as MuiLink, Table, TableBody, TableCell, TableHead, TableRow, Typography,
} from "@mui/material";
import { Link } from "react-router";

import type { WorkflowSummary } from "../api";
import { fmtDate } from "@/shared/lib/scoreUtils";

const when = (iso: string | null) => (iso ? fmtDate(iso) : "");

/** Names are typed by CERT users: plain text only. */
export default function WorkflowList({ workflows }: { workflows: WorkflowSummary[] }) {
  const [showArchived, setShowArchived] = React.useState(false);
  const archived = workflows.filter((w) => w.archived).length;
  return (
    <>
    {archived > 0 && (
      <FormControlLabel label={`Show archived (${archived})`}
        control={<Checkbox size="small" checked={showArchived} onChange={(e) => setShowArchived(e.target.checked)} />} />
    )}
    <Table size="small" aria-label="Workflows">
      <TableHead>
        <TableRow>
          <TableCell>Name</TableCell>
          <TableCell>Current version</TableCell>
          <TableCell>Published</TableCell>
          <TableCell>Last edited</TableCell>
          <TableCell />
        </TableRow>
      </TableHead>
      <TableBody>
        {workflows.filter((w) => showArchived || !w.archived).map((w) => (
          <TableRow key={w.id} hover>
            <TableCell component="th" scope="row">
              <MuiLink component={Link} to={`/workflows/${w.id}`}>{w.name}</MuiLink>
              {w.shipped && <Chip size="small" label="Shipped" sx={{ ml: 1 }} />}
              {w.archived && <Chip size="small" label="Archived" sx={{ ml: 1 }} />}
              {w.description && (
                <Typography variant="body2" color="text.secondary" sx={{ whiteSpace: "pre-line", overflowWrap: "anywhere" }}>{w.description}</Typography>
              )}
            </TableCell>
            <TableCell>{w.number === null ? "Not published" : `Version ${w.number}`}</TableCell>
            <TableCell>{[w.published_by, when(w.published_at)].filter(Boolean).join(" · ")}</TableCell>
            <TableCell>{[w.edited_by, when(w.edited_at ?? null)].filter(Boolean).join(" · ")}</TableCell>
            <TableCell>{w.running && <Chip size="small" color="success" label="Running" />}</TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
    </>
  );
}
