import { Chip, Link as MuiLink, Table, TableBody, TableCell, TableHead, TableRow } from "@mui/material";
import { Link } from "react-router";

import type { WorkflowSummary } from "../api";

const when = (iso: string | null) => (iso ? new Date(iso).toLocaleDateString() : "");

/** Names are typed by CERT users: plain text only. */
export default function WorkflowList({ workflows }: { workflows: WorkflowSummary[] }) {
  return (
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
        {workflows.map((w) => (
          <TableRow key={w.id} hover>
            <TableCell component="th" scope="row">
              <MuiLink component={Link} to={`/workflows/${w.id}`}>{w.name}</MuiLink>
              {w.shipped && <Chip size="small" label="Shipped" sx={{ ml: 1 }} />}
            </TableCell>
            <TableCell>{w.number === null ? "Not published" : `Version ${w.number}`}</TableCell>
            <TableCell>{[w.published_by, when(w.published_at)].filter(Boolean).join(" · ")}</TableCell>
            <TableCell>{[w.edited_by, when(w.edited_at ?? null)].filter(Boolean).join(" · ")}</TableCell>
            <TableCell>{w.running && <Chip size="small" color="success" label="Running" />}</TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}
