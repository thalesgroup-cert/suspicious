import * as React from "react";
import {
  Alert,
  Box,
  Button,
  CircularProgress,
  Drawer,
  Stack,
  Tab,
  Tabs,
  Typography,
  useMediaQuery,
} from "@mui/material";
import { ChevronLeft, ChevronRight } from "@mui/icons-material";
import type { UseMutationResult, UseQueryResult } from "@tanstack/react-query";
import { Skeleton } from "boneyard-js/react";
import { useTheme } from "@mui/material/styles";
import { monoStack } from "@/styles/themes";

import type { InvestigationDetails, InvestigationListResponse } from "@/features/investigation/api";
import type { CaseComment } from "@/features/comments/api";
import { ResultChip, useResultHex, BADGE_W } from "@/shared/components/ResultChip";
import { SheetAccent, SheetHeader, StepButton, headerTint } from "@/shared/components/SheetHeader";
import { CopyIconButton } from "@/shared/components/CopyIconButton";
import { Heading } from "@/shared/components/SheetSection";
import { useAnalysisOpen } from "@/features/submissions/analysisOpen";
import { analysesDone, finishedCount } from "@/features/submissions/utils";
import { flatten } from "@/shared/lib/contrast";
import { humanStatus } from "@/shared/lib/scoreUtils";
import { InvestigationAnalysisTab } from "@/features/investigation/components/InvestigationAnalysisTab";
import { WatcherFindings } from "@/features/submissions/components/WatcherFindings";
import { useWatcherTab } from "@/features/submissions/useAboutDomains";
import { MoreActions, PrimaryActions } from "@/features/investigation/components/InvestigationActions";
import { InvestigationOverview, type EditPayload } from "@/features/investigation/components/InvestigationOverview";
import { CommentThread } from "@/features/comments/CommentThread";
import { tabLabelColors } from "@/features/submissions/tabColors";
import {
  fmtDate,
  groupReportsByArtifact,
  pickClassification,
  pickConfidence,
  pickScore,
} from "@/features/investigation/utils";


const TABS = ["overview", "analysis", "watcher", "discussion", "raw"] as const;
type TabKey = (typeof TABS)[number];

function Panel({ value, tab, children }: { value: TabKey; tab: TabKey; children: React.ReactNode }) {
  return (
    <div role="tabpanel" hidden={tab !== value} id={`investigation-tabpanel-${value}`} aria-labelledby={`investigation-tab-${value}`}>
      {tab === value ? children : null}
    </div>
  );
}

export type InvestigationDrawerProps = {
  open: boolean;
  onClose: () => void;
  /** List row if present in the current page, else the loaded details. */
  drawerRow: InvestigationListResponse["results"][number] | InvestigationDetails | undefined;
  /** The selected case: the target of edit, push and redo. */
  caseId: number;
  detailsQuery: UseQueryResult<InvestigationDetails>;
  editMutation: UseMutationResult<unknown, unknown, EditPayload>;
  editMode: boolean;
  setEditMode: React.Dispatch<React.SetStateAction<boolean>>;
  editScore: string;
  setEditScore: (v: string) => void;
  editConfidence: string;
  setEditConfidence: (v: string) => void;
  editClassification: string;
  setEditClassification: (v: string) => void;
  onRedo: () => void;
  /** CERT and Admin edit the verdict; a CISO does not (the API refuses it). */
  canEdit?: boolean;
  /** Set when the user may challenge this case: shows the Challenge verdict button. */
  onChallenge?: () => void;
  commentsQuery: UseQueryResult<CaseComment[]>;
  addCommentMutation: UseMutationResult<unknown, unknown, string>;
  /** IDs of the current page's rows, in order: previous/next step through them. */
  siblings?: number[];
  onNavigate?: (id: number) => void;
};

export function InvestigationDrawer({
  open, onClose, drawerRow, caseId, detailsQuery: rawDetailsQuery, editMutation, editMode, setEditMode,
  editScore, setEditScore, editConfidence, setEditConfidence, editClassification, setEditClassification,
  onRedo, canEdit = true, onChallenge, commentsQuery, addCommentMutation,
  siblings = [], onNavigate,
}: InvestigationDrawerProps) {
  const theme = useTheme();
  const isPhone = useMediaQuery(theme.breakpoints.down("sm"));

  // While the next case loads, the query still holds the previous case's details as placeholder. Nothing below may read them:
  // edit would seed (and save) the old case's values onto the new one, and Redo, counts and Raw would describe the wrong case.
  const detailsQuery = React.useMemo(
    () => (rawDetailsQuery.isPlaceholderData ? ({ ...rawDetailsQuery, data: undefined, isLoading: true } as unknown as typeof rawDetailsQuery) : rawDetailsQuery),
    [rawDetailsQuery],
  );
  const analysisOpen = useAnalysisOpen(drawerRow?.id, open);
  const detailsReady = !!detailsQuery.data && !detailsQuery.isPlaceholderData && !detailsQuery.isError;
  const analyzerReports = React.useMemo(
    () => detailsQuery.data?.analyzer_reports ?? [],
    [detailsQuery.data]
  );
  const observableGroup = detailsQuery.data?.observable_group;
  const reportGroups = React.useMemo(
    () => groupReportsByArtifact(analyzerReports),
    [analyzerReports]
  );
  const verdictHex = useResultHex(drawerRow?.result ?? "UNKNOWN");
  // This endpoint (serializers/investigations.py get_case_type) types FILE/MAIL/URL/IP/HASH from one primary observable,
  // observable-group cases "IOC", and a case with no observable "UNKNOWN" (the Submissions endpoint uses UNKNOWN for IOC groups).
  const caseType = String(drawerRow?.type ?? "").toUpperCase();
  const multi = caseType === "IOC" || caseType === "UNKNOWN";
  // Only claim "nothing ran" for a finished case; NEW/IN_PROGRESS also have 0 tests while analyzers run.
  const noAnalyzersRan =
    !!drawerRow && detailsReady && String(drawerRow.status).toUpperCase() === "DONE" && drawerRow.tests_done === 0 && analyzerReports.length === 0;
  const status = String(detailsQuery.data?.status ?? "");
  const terminal = status === "DONE" || status === "CHALLENGED";

  // A case not on the current page (deep link, filtered out) has no neighbours.
  const at = drawerRow ? siblings.indexOf(drawerRow.id) : -1;
  const prevId = at < 0 ? null : siblings[at - 1] ?? null;
  const nextId = at < 0 ? null : siblings[at + 1] ?? null;
  const navigate = onNavigate ? (id: number | string) => onNavigate(Number(id)) : undefined;

  // The tab belongs to the case it was picked on: another case opens on Overview.
  const [tabState, setTabState] = React.useState<{ id?: number; tab: TabKey }>({ tab: "overview" });
  // Closing forgets the tab too: reopening the same case starts on Overview.
  const [prevOpen, setPrevOpen] = React.useState(open);
  if (open !== prevOpen) {
    setPrevOpen(open);
    if (!open) setTabState({ tab: "overview" });
  }
  // The Watcher tab exists only when both Watcher connectors are on and Watcher knows a domain of this case.
  const watcher = useWatcherTab(drawerRow?.id);
  const pickedTab: TabKey = tabState.id === drawerRow?.id ? tabState.tab : "overview";
  const tab: TabKey = pickedTab === "watcher" && !watcher.show ? "overview" : pickedTab;
  const tabs = TABS.filter((t) => t !== "watcher" || watcher.show);
  // After Previous/Next the pressed button may become disabled (end of the page) and drop focus: hand it to the other one.
  const stepped = React.useRef<"prev" | "next" | null>(null);
  const prevBtn = React.useRef<HTMLButtonElement>(null);
  const nextBtn = React.useRef<HTMLButtonElement>(null);
  React.useEffect(() => {
    const s = stepped.current;
    if (!s) return;
    stepped.current = null;
    if (s === "prev" && prevId == null) nextBtn.current?.focus();
    if (s === "next" && nextId == null) prevBtn.current?.focus();
  }, [drawerRow?.id, prevId, nextId]);

  const rawJson = JSON.stringify(detailsQuery.data?.raw ?? detailsQuery.data, null, 2);

  // Same number as the Analysis tab once it is loaded; the stored counter lags.
  const doneCount = drawerRow?.tests_done == null ? null : detailsReady ? finishedCount(analyzerReports) : drawerRow.tests_done;
  const tabLabel = (t: TabKey) =>
    t === "overview" ? "Overview"
    : t === "analysis" ? (detailsQuery.data ? `Analysis (${analyzerReports.length})` : "Analysis")
    : t === "watcher" ? `Watcher (${watcher.count})`
    : t === "discussion" ? (commentsQuery.data ? `Comments (${commentsQuery.data.length})` : "Comments")
    : "Raw";

  // Edit verdict: back to Overview, seed the form from the saved values (as the old Edit button did); the Score field autofocuses.
  const startEdit = () => {
    if (!detailsReady || !drawerRow) return;
    setTabState({ id: drawerRow.id, tab: "overview" });
    // Already editing: the form stays as typed; just bring the user back to it.
    if (editMode) { requestAnimationFrame(() => document.getElementById("investigation-edit-score")?.focus()); return; }
    const score = pickScore(detailsQuery.data);
    const confidence = pickConfidence(detailsQuery.data);
    const classification = pickClassification(detailsQuery.data);
    setEditScore(score == null ? "" : String(score));
    setEditConfidence(confidence == null ? "" : String(confidence));
    setEditClassification(String(classification).toUpperCase());
    editMutation.reset();
    setEditMode(true);
  };

  return (
      <Drawer
        anchor="right"
        open={open}
        onClose={onClose}
        slotProps={{
          paper: {
            "aria-labelledby": "investigation-drawer-title",
            sx: (theme) => ({
              width: { xs: "100%", sm: 620 },
              p: 0,
              borderLeft: `1px solid ${theme.palette.divider}`,
              // Solid paper, as in the Submissions sheet: a translucent gradient lets the list show through on light themes.
              background: theme.palette.background.paper,
              color: theme.palette.text.primary,
              overflow: "hidden",
            }),
          },
        }}
      >
        {!drawerRow ? (
          <Box sx={{ p: 2 }}><Alert severity="info">Select a row.</Alert></Box>
        ) : (
          <Stack sx={{ height: "100%" }}>
            <SheetHeader sx={{ pb: 0 }}>
              <SheetAccent hex={verdictHex} />
              {/* Row 1: identity on the left; More and Close are utilities and always fit beside it, even at 390px. */}
              <Stack direction="row" spacing={1} sx={{ alignItems: "center", justifyContent: "space-between" }}>
                <Stack direction="row" spacing={0.25} sx={{ alignItems: "center", minWidth: 0 }}>
                  <Typography id="investigation-drawer-title" variant="h2" component="h2" sx={{ mr: 0.25 }}>#{drawerRow.id}</Typography>
                  <CopyIconButton text={String(drawerRow.id)} title="Copy ID" />
                  <StepButton label="Previous case" target={prevId} onNavigate={navigate} btnRef={prevBtn} onStep={() => { stepped.current = "prev"; }}><ChevronLeft fontSize="small" /></StepButton>
                  <StepButton label="Next case" target={nextId} onNavigate={navigate} btnRef={nextBtn} onStep={() => { stepped.current = "next"; }}><ChevronRight fontSize="small" /></StepButton>
                </Stack>
                <Stack direction="row" spacing={0.5} sx={{ alignItems: "center", flexShrink: 0 }}>
                  <MoreActions id={caseId} detailsReady={detailsReady} terminal={terminal} onRedo={onRedo} />
                  <Button onClick={onClose}>Close</Button>
                </Stack>
              </Stack>

              {/* Row 2: Edit verdict sits beside the verdict it changes. Phones: when the buttons drop below the chip they start at the content edge. */}
              <Stack direction="row" useFlexGap sx={{ mt: 1.25, alignItems: "center", flexWrap: "wrap", gap: 1 }}>
                <ResultChip result={drawerRow.result} status={drawerRow.status} minWidth={BADGE_W} size="medium" behind={[flatten(headerTint(theme), theme.palette.background.paper)]} />
                <Stack direction="row" spacing={1} sx={{ alignItems: "center", ml: isPhone ? 0 : "auto" }}>
                  <PrimaryActions key={caseId} id={caseId} detailsReady={detailsReady} canEdit={canEdit} onEdit={startEdit} onChallenge={onChallenge} compact={isPhone} />
                </Stack>
              </Stack>
              <Typography variant="body2" color="text.secondary" sx={{ mt: 1 }}>
                {[
                  humanStatus(drawerRow.status),
                  // Analysts read the raw type ("IOC", "MAIL"); only the typeless UNKNOWN gets a word.
                  caseType === "UNKNOWN" ? "Indicators" : drawerRow.type,
                  doneCount == null ? null : analysesDone(doneCount),
                  fmtDate(drawerRow.created_at),
                ].filter(Boolean).join(" · ")}
              </Typography>

              <Tabs
                value={tab}
                onChange={(_, v: TabKey) => setTabState({ id: drawerRow.id, tab: v })}
                variant="scrollable"
                scrollButtons="auto"
                allowScrollButtonsMobile
                aria-label="Investigation sections"
                // The header's bottom border is the tab rule; some themes add their own, which would double it.
                sx={(theme) => {
                  const c = tabLabelColors(theme);
                  return {
                    mt: 1, minHeight: 40, borderBottom: 0,
                    // Phones: no 90px tab minimum, narrower padding, and no theme capitals or tracking (they widened the longest tab label past 390px), so all four labels fit.
                    "& .MuiTab-root": {
                      minHeight: 40, minWidth: { xs: 0, sm: 90 }, color: c.unselected, textShadow: "none",
                      px: 1.5,
                      [theme.breakpoints.down("sm")]: { paddingInline: theme.spacing(1.25), textTransform: "none", letterSpacing: "normal" },
                    },
                    "& .MuiTab-root.Mui-selected": { color: c.selected },
                  };
                }}
              >
                {tabs.map((t) => (
                  <Tab key={t} value={t} id={`investigation-tab-${t}`} aria-controls={`investigation-tabpanel-${t}`} label={tabLabel(t)} />
                ))}
              </Tabs>
            </SheetHeader>

            <Box sx={{ flex: 1, minHeight: 0, overflowY: "auto" }}>
            <Skeleton
              name="investigation-drawer-details"
              loading={rawDetailsQuery.isFetching && rawDetailsQuery.isPlaceholderData}
              animate="shimmer"
            >
            <Box>
              <Panel value="overview" tab={tab}>
                {/* Keyed by case: the mail preview and screenshot keep load/error state that belongs to one case. */}
                <InvestigationOverview
                  key={drawerRow.id}
                  row={drawerRow}
                  caseId={caseId}
                  detailsQuery={detailsQuery}
                  multi={multi}
                  // The group's own list is the real count; report targets are the fallback for cases without one.
                  observableCount={detailsQuery.isLoading ? 0 : observableGroup?.observables.length ?? reportGroups.length}
                  noAnalyzersRan={noAnalyzersRan}
                  verdictHex={verdictHex}
                  editMutation={editMutation}
                  canEdit={canEdit}
                  // No form (so no Save) without this case's own details: the page also leaves edit mode on a case change.
                  editMode={editMode && detailsReady}
                  onCancelEdit={() => { setEditMode(false); editMutation.reset(); }}
                  editScore={editScore}
                  setEditScore={setEditScore}
                  editConfidence={editConfidence}
                  setEditConfidence={setEditConfidence}
                  editClassification={editClassification}
                  setEditClassification={setEditClassification}
                  onOpenWatcher={() => {
                    setTabState({ id: drawerRow.id, tab: "watcher" });
                    requestAnimationFrame(() => document.getElementById("investigation-tab-watcher")?.focus());
                  }}
                />
              </Panel>

              <Panel value="analysis" tab={tab}>
                {/* Keyed by case: another case starts from the default expansion (the drawer unmounts on close). */}
                <InvestigationAnalysisTab
                  key={drawerRow.id}
                  openState={analysisOpen.openState}
                  onOpenState={analysisOpen.onOpenState}
                  reports={analyzerReports}
                  observableGroup={observableGroup}
                  isLoading={detailsQuery.isLoading}
                  isError={detailsQuery.isError}
                />
              </Panel>

              <Panel value="watcher" tab={tab}>
                <WatcherFindings caseId={caseId} />
              </Panel>

              <Panel value="discussion" tab={tab}>
                <CommentThread
                  title="Comments"
                  comments={commentsQuery.data ?? []}
                  isLoading={commentsQuery.isLoading}
                  onAdd={(body) => addCommentMutation.mutateAsync(body)}
                  isAdding={addCommentMutation.isPending}
                />
              </Panel>

              <Panel value="raw" tab={tab}>
                {/* The tab isolates the payload, so no accordion and no inner scroll box: the panel scrolls. */}
                <Box component="section" sx={{ px: 2.25, pt: 2, pb: 2 }}>
                  <Stack direction="row" spacing={0.5} sx={{ alignItems: "center", mb: 1 }}>
                    <Heading title="Raw API payload" />
                    {detailsQuery.data ? <CopyIconButton text={rawJson} title="Copy payload" /> : null}
                  </Stack>
                  {detailsQuery.isLoading ? <CircularProgress size={16} /> : detailsQuery.isError ? (
                    <Alert severity="warning">Could not load.</Alert>
                  ) : (
                    <Box component="pre" sx={(t) => ({
                      m: 0, p: 1.25, borderRadius: 2, border: 1, borderColor: "divider",
                      bgcolor: "action.hover", color: "text.primary",
                      // Wrapped, not side-scrolled: a long payload would otherwise hide its scrollbar at the bottom.
                      whiteSpace: "pre-wrap", overflowWrap: "anywhere", fontFamily: monoStack, fontSize: t.typography.caption.fontSize, lineHeight: 1.45,
                    })}>
                      {rawJson}
                    </Box>
                  )}
                </Box>
              </Panel>
            </Box>
            </Skeleton>
            </Box>
          </Stack>
        )}
      </Drawer>
  );
}
