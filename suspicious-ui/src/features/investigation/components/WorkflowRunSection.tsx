import { Alert, Box, Stack, Typography } from "@mui/material";
import { useQuery } from "@tanstack/react-query";

import { getWorkflowRun, type WorkflowItem, type WorkflowRun, type WorkflowStatus, type WorkflowStep } from "@/features/investigation/api";
import { Section } from "@/shared/components/SheetSection";
import { humanStatus } from "@/shared/lib/scoreUtils";
import { monoStack } from "@/styles/themes";
import { fmtDateTime } from "@/shared/lib/scoreUtils";

const DECIDED_BY: Record<string, string> = {
  "deny-listed": "on a deny list",
  "item-dangerous": "the sources agree that an item is dangerous",
  "points-dangerous": "15 points or more",
  "item-suspicious": "a source flags an item",
  "points-suspicious": "6 points or more",
  "not-checked": "a required check did not answer",
  "sender-proven": "the sender is proven",
  "nothing-found": "nothing found, sender not proven",
};
const NOT_ANSWERED: Partial<Record<WorkflowStatus, string>> = { failed: "Failed", skipped: "Skipped", no_data: "No data" };

// Labels, notes and details come from the mail: plain text only, never markup or links.
const wrap = { overflowWrap: "anywhere" } as const;
const mono = { ...wrap, fontFamily: monoStack } as const;

const flagged = (i: WorkflowItem) => i.sources.filter((s) => s.verdict === "malicious" || s.verdict === "suspicious");

/** The lines of one item: what it was found to hold, or else why nothing is listed. */
function findings(i: WorkflowItem): string[] {
  const out = [
    ...i.facts.map((f) => (f.points ? `+${f.points} ${f.note}` : f.note)),
    ...flagged(i).map((s) => `${s.name}: ${s.verdict}`),
  ];
  const failed = i.sources.filter((s) => s.verdict === "failed").length;
  if (failed) out.push(`${failed} source${failed === 1 ? "" : "s"} failed`);
  // With nothing listed, the detail is shown by clearText; a YARA detail only repeats the rule names of its facts.
  const said = (part: string) => i.facts.some((f) => f.note.includes(part));
  if (out.length && i.status === "done" && i.detail && !i.detail.split(", ").every(said)) out.push(i.detail);
  return out;
}

const noVerdict = (i: WorkflowItem) => i.sources.length > 0 && i.sources.every((s) => s.verdict === "no-data" || s.verdict === "failed");

/** For items with nothing to list: one that no source judged must not read as clear. */
function clearText(items: WorkflowItem[]): string {
  if (items[0].status === "nothing") return "Nothing to check";
  const silent = items.filter(noVerdict).length;
  if (silent) return `No verdict from any source${silent < items.length ? ` for ${silent} of ${items.length}` : ""}`;
  return items[0].detail || "Nothing found";
}

function notAnswered(status: WorkflowStatus, detail: string): string | null {
  const word = NOT_ANSWERED[status];
  return word ? (detail ? `${word}: ${detail}` : word) : null;
}

function Lines({ lines }: { lines: string[] }) {
  return lines.map((line, n) => <Typography key={n} variant="body2" sx={wrap}>{line}</Typography>);
}

function Step({ step }: { step: WorkflowStep }) {
  const [worst, ...rest] = step.items;
  const count = step.items.filter((i) => i.item).length;
  const unanswered = step.items.filter((i) => i.status === step.status);
  const word = NOT_ANSWERED[step.status];
  const gap = word && unanswered.length < step.items.length
    ? `${word} for ${unanswered.length} of ${step.items.length}${unanswered[0].detail ? `: ${unanswered[0].detail}` : ""}`
    : notAnswered(step.status, unanswered[0]?.detail ?? "");
  const found = findings(worst);
  return (
    <Box component="li" sx={{ display: "grid", gridTemplateColumns: { xs: "1fr", sm: "11rem 1fr" }, columnGap: 1.5 }}>
      <Typography variant="body2" data-step sx={{ fontWeight: 650 }}>
        {count ? `${step.label} (${count})` : step.label}
      </Typography>
      <Box sx={{ minWidth: 0 }}>
        {gap ? <Typography variant="body2" sx={wrap}>{gap}</Typography> : null}
        {step.points && !found[0]?.startsWith(`+${step.points} `) ? (
          <Typography variant="body2">{`+${step.points} in all`}</Typography>
        ) : null}
        <Lines lines={found} />
        {found.length && worst.item ? <Typography variant="caption" sx={{ ...mono, display: "block" }}>{worst.item}</Typography> : null}
        {!gap && !found.length ? (
          <Typography variant="body2" color="text.secondary" sx={wrap}>{clearText(step.items)}</Typography>
        ) : null}
        {rest.length ? (
          <details>
            <Typography component="summary" variant="caption" sx={{ cursor: "pointer" }}>
              {`${rest.length} more in ${step.label}`}
            </Typography>
            <Stack component="ul" spacing={0.75} sx={{ m: 0, mt: 0.5, pl: 2 }}>
              {rest.map((i, n) => (
                <li key={n}>
                  <Typography variant="body2" sx={mono}>{i.item || "The message"}</Typography>
                  <Lines lines={[notAnswered(i.status, i.detail), ...findings(i)].filter((l): l is string => !!l)} />
                  {!NOT_ANSWERED[i.status] && !findings(i).length ? <Lines lines={[clearText([i])]} /> : null}
                </li>
              ))}
            </Stack>
          </details>
        ) : null}
      </Box>
    </Box>
  );
}

/** What the workflow would have said about this case, beside the verdict of that time. Absent when no run is stored. */
export function WorkflowRunSection({ caseId }: { caseId: number }) {
  const { data: run, error } = useQuery({ queryKey: ["workflowRun", caseId], queryFn: () => getWorkflowRun(caseId) });
  const status = (error as { response?: { status?: number } } | null)?.response?.status;
  if (error && status !== 404) {
    return (
      <Section title="Workflow comparison">
        <Alert severity="warning" sx={{ py: 0.5 }}>Could not load the workflow comparison.</Alert>
      </Section>
    );
  }
  if (!run) return null;
  return (
    <Section title="Workflow comparison">
      <WorkflowRunView run={run} />
    </Section>
  );
}

/** What a run says: its level and points, the steps, and the rule that decided. Used by the case page and by "Try". */
export function WorkflowRunView({ run }: { run: WorkflowRun }) {
  const seconds = run.duration_ms < 1000 ? "under 1 s" : `${Math.round(run.duration_ms / 1000)} s`;
  return (
    <Stack spacing={1.25}>
      <Box>
        <Typography variant="caption" color="text.secondary" sx={{ display: "block" }}>
          {`${run.workflow}, ${run.version === null ? "saved draft" : `version ${run.version}`} · ${seconds} · finished ${fmtDateTime(run.finished_at)}`}
        </Typography>
        <Stack direction="row" useFlexGap spacing={2.5} sx={{ flexWrap: "wrap" }}>
          <Typography variant="body2">{`At the time of the run: ${run.today ? humanStatus(run.today) : "no verdict"}`}</Typography>
          <Typography variant="body2" sx={{ fontWeight: 650 }}>
            {`Workflow: ${humanStatus(run.level)}, ${run.points} point${run.points === 1 ? "" : "s"}`}
          </Typography>
        </Stack>
        <Typography variant="body2" color="text.secondary">The workflow does not change this case.</Typography>
      </Box>
      <Stack component="ul" spacing={1} sx={{ m: 0, p: 0, listStyle: "none" }}>
        {run.steps.map((step, n) => <Step key={n} step={step} />)}
      </Stack>
      <Box>
        <Typography variant="body2">{`Decided by: ${DECIDED_BY[run.rule] ?? run.rule}`}</Typography>
        <Typography variant="body2" color="text.secondary" sx={wrap}>{run.reason}</Typography>
        {run.not_reached.length ? (
          <Typography variant="body2" sx={wrap}>{`Not reached: ${run.not_reached.join(", ")}`}</Typography>
        ) : null}
        {Object.entries(run.left_out).map(([kind, n]) => (
          <Typography key={kind} variant="body2">{`${n} more ${kind}${n === 1 ? "" : "s"} not checked`}</Typography>
        ))}
      </Box>
    </Stack>
  );
}
