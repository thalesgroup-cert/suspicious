import * as React from "react";
import { Accordion, AccordionDetails, AccordionSummary, Alert, Box, Button, Chip, IconButton, Link as MuiLink, Stack, ToggleButton, ToggleButtonGroup, Typography } from "@mui/material";
import ExpandMoreIcon from "@mui/icons-material/ExpandMore";
import RedoIcon from "@mui/icons-material/Redo";
import UndoIcon from "@mui/icons-material/Undo";
import { useSnackbar } from "notistack";
import { Link as RouterLink, useBlocker, useNavigate } from "react-router";

import { ConfirmDialog } from "@/features/settings/components/ConfirmDialog";

import { asConflict, getWorkflow } from "../api";
import type { BlocksCatalog, Conflict, Problem, TryResult, WorkflowDetail } from "../api";
import { useChoose, usePublish, useSave, useWorkflows } from "../hooks";
import { order, startId } from "../model";
import type { Definition } from "../model";
import { stepLabel } from "../steps";
import { useDraft } from "../useDraft";
import { useThemeMode } from "@/styles/ThemeStore";
import CheckSettings from "./CheckSettings";
import HistoryPanel from "./HistoryPanel";
import ConflictAlert from "./ConflictAlert";
import FlowCanvas from "./FlowCanvas";
import ManageWorkflow from "./ManageWorkflow";
import NewWorkflowDialog from "./NewWorkflowDialog";
import ProblemsAlert from "./ProblemsAlert";
import PublishDialog from "./PublishDialog";
import StepList from "./StepList";
import ReplayPanel from "./ReplayPanel";
import { download } from "../transfer";
import TryPanel from "./TryPanel";

type Props = { detail: WorkflowDetail; catalog: BlocksCatalog };

/** Side by side, a column stays on screen and scrolls by itself, so a long list does not carry the settings away. */
const COLUMN = { position: { md: "sticky" }, top: 16, alignSelf: "start", maxHeight: { md: "calc(100vh - 32px)" },
  overflowY: { md: "auto" }, minWidth: 0 } as const;

export default function WorkflowEditor({ detail, catalog }: Props) {
  const draft = useDraft(detail);
  // Over a moving backdrop (Lure) the columns need their own solid ground to be read.
  const solid = useThemeMode().capabilities.effects.hasGlyphSmokeEffect;
  const column = solid ? { ...COLUMN, bgcolor: "background.paper", borderRadius: 2, px: 1 } : COLUMN;
  const { enqueueSnackbar } = useSnackbar();
  const list = useWorkflows();
  const save = useSave();
  const publish = usePublish();
  const choose = useChoose();
  const [selected, setSelected] = React.useState(() => order(draft.definition)[0] ?? "");
  const [view, setView] = React.useState<"steps" | "graph">("steps");
  const [copying, setCopying] = React.useState(false);
  const [publishing, setPublishing] = React.useState(false);
  const [running, setRunning] = React.useState(false);
  const [problems, setProblems] = React.useState<Problem[]>(detail.problems);
  const [loading, setLoading] = React.useState<Definition | null>(null);
  const [conflict, setConflict] = React.useState<Conflict | null>(null);
  const [published, setPublished] = React.useState<number | null>(null);
  // Revision of the draft that Check found clean; an edit makes the message stale.
  const [tried, setTried] = React.useState<TryResult | null>(null);
  const settingsRef = React.useRef<HTMLDivElement>(null);
  const [checked, setChecked] = React.useState<number | null>(null);
  const current = draft.definition.blocks[selected] ? selected : (startId(draft.definition) ?? order(draft.definition)[0] ?? null);

  // Only while dirty: an always-on handler makes the browser nag on every close.
  React.useEffect(() => {
    if (!draft.dirty) return;
    const onBeforeUnload = (e: BeforeUnloadEvent) => e.preventDefault();
    window.addEventListener("beforeunload", onBeforeUnload);
    return () => window.removeEventListener("beforeunload", onBeforeUnload);
  }, [draft.dirty]);
  // Ctrl+Z and Ctrl+Shift+Z (Ctrl+Y) undo and redo, but a text field keeps its own undo
  const { undo, redo } = draft;
  React.useEffect(() => {
    if (detail.shipped) return;
    const onKey = (e: KeyboardEvent) => {
      const at = e.target as HTMLElement | null;
      if (at && (at.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(at.tagName) && at.getAttribute("role") !== "switch")) return;
      if (!(e.ctrlKey || e.metaKey)) return;
      const key = e.key.toLowerCase();
      if (key === "z" && !e.shiftKey) { e.preventDefault(); undo(); }
      else if ((key === "z" && e.shiftKey) || key === "y") { e.preventDefault(); redo(); }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [detail.shipped, undo, redo]);
  const navigate = useNavigate();
  const deleted = React.useRef(false); // nothing is left to save once it is deleted
  const blocker = useBlocker(({ currentLocation, nextLocation }) =>
    !deleted.current && draft.dirty && currentLocation.pathname !== nextLocation.pathname);

  async function saveDraft(check = false): Promise<boolean> {
    try {
      const sent = draft.definition;
      const saved = await save.mutateAsync({ id: detail.id, definition: sent, revision: draft.revision });
      draft.markSaved(saved.revision, sent);
      setProblems(saved.problems);
      setConflict(null);
      setPublished(null);
      setChecked(check && saved.problems.length === 0 ? saved.revision : null);
      if (draft.dirty) setTried(null); // the saved edits may have changed the blocks the path names
      return true;
    } catch (error) {
      const c = asConflict(error);
      if (c) setConflict(c);
      return false;
    }
  }

  async function publishDraft(note: string) {
    try {
      const done = await publish.mutateAsync({ id: detail.id, revision: draft.revision, note });
      setPublished(done.number);
      setConflict(null);
    } catch (error) {
      const c = asConflict(error);
      if (c) setConflict(c);
      const found = (error as { response?: { status?: number; data?: { problems?: Problem[] } } })?.response;
      if (found?.status === 400 && Array.isArray(found.data?.problems)) setProblems(found.data.problems);
    }
    setPublishing(false);
  }

  async function loadTheirs() {
    let fresh: WorkflowDetail;
    try {
      fresh = await getWorkflow(detail.id);
    } catch {
      enqueueSnackbar("Could not load that version.", { variant: "error" });
      return;
    }
    draft.reset(fresh.draft ?? draft.definition, fresh.revision);
    setProblems(fresh.problems);
    setConflict(null);
  }

  function loadVersion(definition: Definition) {
    draft.reset(definition, draft.revision, false);
    setSelected(startId(definition) ?? "");
    setLoading(null);
  }

  const label = (id: string) => stepLabel(id, draft.definition.blocks[id], catalog.checks);
  const editable = !detail.shipped;
  const canRun = detail.number !== null && !detail.running && !detail.archived;

  return (
    <Stack spacing={2}>
      <MuiLink component={RouterLink} to="/workflows" underline="hover" sx={{ alignSelf: "flex-start" }}>All workflows</MuiLink>
      <Stack direction="row" spacing={1} sx={{ alignItems: "center", flexWrap: "wrap" }}>
        <Typography variant="h4" component="h1" sx={{ mr: 1 }}>{detail.name}</Typography>
        {detail.shipped && <Chip label="Shipped" />}
        {detail.running && <Chip color="success" label="Running" />}
        {detail.archived && <Chip label="Archived" />}
        {save.isPending ? <Chip color="info" label="Saving…" />
          : draft.dirty ? <Chip color="warning" label="Unsaved changes" />
            : editable && <Chip variant="outlined" label="All changes saved" />}
        <Box sx={{ flexGrow: 1 }} />
        {editable && (
          <>
            <IconButton aria-label="Undo" title="Undo (Ctrl+Z)" disabled={!draft.canUndo} onClick={draft.undo}><UndoIcon /></IconButton>
            <IconButton aria-label="Redo" title="Redo (Ctrl+Shift+Z)" disabled={!draft.canRedo} onClick={draft.redo}><RedoIcon /></IconButton>
          </>
        )}
        {editable && <Button variant="outlined" disabled={save.isPending || !draft.dirty} onClick={() => void saveDraft()}>Save draft</Button>}
        {editable && <Button variant="outlined" disabled={save.isPending} title="Saves the draft, then checks it" onClick={() => void saveDraft(true)}>Check</Button>}
        {editable && (
          <Button variant="contained" disabled={draft.dirty || save.isPending || problems.length > 0} onClick={() => setPublishing(true)}>
            Publish…
          </Button>
        )}
        <Button variant="outlined" title="Downloads this workflow as a JSON file"
          onClick={() => download(detail.name, draft.definition)}>Export</Button>
        {editable && <ManageWorkflow workflow={detail}
          onDeleted={() => { deleted.current = true; navigate("/workflows"); }} />}
        {canRun && <Button variant="outlined" onClick={() => setRunning(true)}>Run this workflow</Button>}
      </Stack>
      {detail.description && (
        <Typography color="text.secondary" sx={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>{detail.description}</Typography>
      )}
      {detail.shipped && (
        <Alert severity="info" action={<Button color="inherit" onClick={() => setCopying(true)}>Copy to edit</Button>}>
          A shipped workflow is read only. Copy it to change it.
        </Alert>
      )}
      {published !== null && <Alert severity="success">{`Published as version ${published}`}</Alert>}
      {conflict && <ConflictAlert conflict={conflict} onLoadTheirs={loadTheirs}
        onKeepMine={() => { draft.rebase(conflict.revision); setConflict(null); }} />}
      {checked === draft.revision && !draft.dirty && <Alert severity="success">No problems found. The draft is saved and can be published.</Alert>}
      <ProblemsAlert problems={problems} stale={draft.dirty} label={label} onSelect={(id) => {
        if (!draft.definition.blocks[id]) return;
        setSelected(id);
        // the list can be long: bring the settings of the step into view
        requestAnimationFrame(() => settingsRef.current?.scrollIntoView({ behavior: "smooth", block: "start" }));
      }} />
      <ToggleButtonGroup exclusive size="small" aria-label="View" value={view}
        onChange={(_, next: "steps" | "graph" | null) => next && setView(next)} sx={{ alignSelf: "flex-start" }}>
        <ToggleButton value="steps">Steps</ToggleButton>
        <ToggleButton value="graph">Graph</ToggleButton>
      </ToggleButtonGroup>
      <Box sx={{ display: "grid", gap: 3,
        gridTemplateColumns: { xs: "1fr", md: view === "graph" ? "2fr minmax(300px, 1fr)" : "minmax(260px, 1fr) 2fr" } }}>
        {view === "graph" ? (
          <FlowCanvas definition={draft.definition} checks={catalog.checks} problems={problems} selected={current ?? ""}
            readOnly={detail.shipped} maxBlocks={catalog.max_blocks} edit={draft.edit} onSelect={setSelected}
            trace={draft.dirty ? null : (tried?.path ?? null)}
            onRefused={(reason) => enqueueSnackbar(reason, { variant: "warning" })} />
        ) : (
          <Box sx={column}>
            <StepList definition={draft.definition} checks={catalog.checks} selected={current ?? ""} problems={problems}
              onSelect={setSelected} />
          </Box>
        )}
        <Box ref={settingsRef} sx={{ ...column, scrollMarginTop: 16, pt: 1 }}>
          {current ? (
            <CheckSettings key={current} definition={draft.definition} id={current} catalog={catalog} readOnly={detail.shipped}
              edit={draft.edit} select={setSelected} />
          ) : <Typography>This workflow has no steps.</Typography>}
        </Box>
      </Box>
      {detail.versions.length > 0 && (
        <Accordion slotProps={{ transition: { unmountOnExit: true } }}>
          <AccordionSummary expandIcon={<ExpandMoreIcon />}>History</AccordionSummary>
          <AccordionDetails>
            <HistoryPanel id={detail.id} versions={detail.versions} currentNumber={detail.number}
              onLoad={(definition) => (draft.dirty ? setLoading(definition) : loadVersion(definition))} />
          </AccordionDetails>
        </Accordion>
      )}
      <Accordion slotProps={{ transition: { unmountOnExit: true } }}>
        <AccordionSummary expandIcon={<ExpandMoreIcon />}>Try on a past case</AccordionSummary>
        <AccordionDetails><TryPanel workflowId={detail.id} dirty={draft.dirty} revision={draft.revision} onSaveFirst={saveDraft} onResult={setTried} /></AccordionDetails>
      </Accordion>
      <Accordion slotProps={{ transition: { unmountOnExit: true } }}
        defaultExpanded={sessionStorage.getItem(`workflow-replay:${detail.id}`) !== null}>
        <AccordionSummary expandIcon={<ExpandMoreIcon />}>Replay on past cases</AccordionSummary>
        <AccordionDetails><ReplayPanel workflowId={detail.id} dirty={draft.dirty} revision={draft.revision} onSaveFirst={saveDraft} /></AccordionDetails>
      </Accordion>
      {list.data && (
        <NewWorkflowDialog open={copying} workflows={list.data.workflows} defaultCopyId={detail.id}
          onClose={() => setCopying(false)} />
      )}
      <PublishDialog open={publishing} busy={publish.isPending} onClose={() => setPublishing(false)} onPublish={publishDraft} />
      <ConfirmDialog open={running} title="Run this workflow?"
        body="Compare mode will run this one on finalized mails, in place of the workflow that runs now. It runs the published version, not the draft on screen."
        confirmLabel="Run this one" onCancel={() => setRunning(false)}
        onConfirm={async () => { try { await choose.mutateAsync(detail.id); } catch { /* the toast shows it */ } setRunning(false); }} />
      <ConfirmDialog open={loading !== null} title="Discard unsaved changes?"
        body="Loading this version replaces the edits you have not saved." confirmLabel="Discard" destructive
        onConfirm={() => loading && loadVersion(loading)} onCancel={() => setLoading(null)} />
      <ConfirmDialog open={blocker.state === "blocked"} title="Discard unsaved changes?"
        body="Your edits have not been saved and will be lost if you leave." confirmLabel="Discard" destructive
        onConfirm={() => blocker.state === "blocked" && blocker.proceed()}
        onCancel={() => blocker.state === "blocked" && blocker.reset()} />
    </Stack>
  );
}
