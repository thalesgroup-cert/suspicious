import * as React from "react";
import {
  Alert, Button, Container, Dialog, DialogActions, DialogContent, DialogContentText, DialogTitle, LinearProgress,
  Link, Stack, Switch, Table, TableBody, TableCell, TableContainer, TableHead, TableRow, Typography,
} from "@mui/material";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link as RouterLink } from "react-router";

import { deleteRule, listRules, updateRule, type YaraRule } from "@/features/yara/api";
import RuleDialog from "@/features/yara/components/RuleDialog";
import { refusal, when } from "@/features/yara/format";

export default function YaraRulesPage() {
  const qc = useQueryClient();
  const query = useQuery({ queryKey: ["yara-rules"], queryFn: listRules, retry: false });
  const [editing, setEditing] = React.useState<number | "new" | null>(null);
  const [removing, setRemoving] = React.useState<YaraRule | null>(null);
  const refresh = () => qc.invalidateQueries({ queryKey: ["yara-rules"] });
  const toggle = useMutation({
    mutationFn: (r: YaraRule) => updateRule(r.id, { revision: r.revision, enabled: !r.enabled }),
    onSettled: refresh, // also after a refusal: someone else changed the rule
  });
  const remove = useMutation({ mutationFn: (id: number) => deleteRule(id), onSettled: refresh });
  const failed = toggle.error ?? remove.error;

  return (
    <Container maxWidth="lg" sx={{ py: 3 }}>
      <Link component={RouterLink} to="/workflows">Workflows</Link>
      <Stack direction="row" sx={{ mb: 1, alignItems: "center", justifyContent: "space-between" }}>
        <Typography variant="h4" component="h1">YARA rules</Typography>
        <Button variant="contained" onClick={() => setEditing("new")} disabled={!query.data}>New rule</Button>
      </Stack>
      <Typography color="text.secondary" sx={{ mb: 2 }}>
        Used by the workflow check "YARA rules", with the shipped rules and the server's rules folder.
      </Typography>
      {query.isLoading && <LinearProgress aria-label="Loading rules" />}
      {query.isError && <Alert severity="error">Could not load the rules.</Alert>}
      {failed && <Alert severity="error" sx={{ mb: 2 }}>{refusal(failed)}</Alert>}
      {query.data && query.data.rules.length === 0 && <Typography>No rule written here yet.</Typography>}
      {query.data && query.data.rules.length > 0 && (
        <TableContainer>
          <Table size="small" aria-label="YARA rules">
            <TableHead>
              <TableRow>
                <TableCell>Name</TableCell><TableCell>On</TableCell><TableCell>Last change</TableCell>
                <TableCell align="right">Actions</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {query.data.rules.map((r) => (
                <TableRow key={r.id}>
                  <TableCell>{r.name}</TableCell>
                  <TableCell>
                    <Switch checked={r.enabled} disabled={toggle.isPending} onChange={() => { remove.reset(); toggle.mutate(r); }}
                      slotProps={{ input: { role: "switch", "aria-label": `Rule ${r.name} is on` } }} />
                  </TableCell>
                  <TableCell>{`${r.updated_by ?? "a removed account"}, ${when(r.updated_at)}`}</TableCell>
                  <TableCell align="right">
                    <Button size="small" aria-label={`Edit ${r.name}`} onClick={() => setEditing(r.id)}>Edit</Button>
                    <Button size="small" color="error" aria-label={`Delete ${r.name}`} onClick={() => setRemoving(r)}>Delete</Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </TableContainer>
      )}
      {editing !== null && <RuleDialog id={editing === "new" ? null : editing} onClose={() => setEditing(null)} />}
      {removing && (
        <Dialog open onClose={() => setRemoving(null)} aria-labelledby="yara-delete-title">
          <DialogTitle id="yara-delete-title">Delete {removing.name}?</DialogTitle>
          <DialogContent>
            <DialogContentText>The next run no longer uses it. Its history stays in the database.</DialogContentText>
          </DialogContent>
          <DialogActions>
            <Button onClick={() => setRemoving(null)}>Cancel</Button>
            <Button color="error" variant="contained" onClick={() => { toggle.reset(); remove.mutate(removing.id); setRemoving(null); }}>Delete</Button>
          </DialogActions>
        </Dialog>
      )}
    </Container>
  );
}
