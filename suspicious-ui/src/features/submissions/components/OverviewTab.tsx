import * as React from "react";
import { Box, Button, Chip, Stack, Typography } from "@mui/material";
import type { AiAssessment, CaseNarration, SubmissionAnalyzerReport, SubmissionCaseInfos, SubmissionResult, SubmissionRow } from "@/features/submissions/api";
import { adviceFor } from "@/features/submissions/advice";
import { plainWords, prettyResult, reportSucceeded, riskPalette } from "@/features/submissions/utils";
import { RiskChip } from "@/features/submissions/components/AnalyzerReportCard";
import { AiAssessmentSection } from "@/features/submissions/components/AiAssessmentSection";
import { CaseNarrationSection } from "@/features/submissions/components/CaseNarrationSection";
import { AllowListSection } from "@/features/submissions/components/AllowListSection";
import { WatcherPreview } from "@/features/submissions/components/WatcherPreview";
import { CopyIconButton } from "@/shared/components/CopyIconButton";
import MailPreview from "@/shared/components/MailPreview";
import { Section, Stat } from "@/shared/components/SheetSection";
import { getRiskTone, normalizeScore } from "@/shared/lib/scoreUtils";
import { monoStack } from "@/styles/themes";

type OverviewTabProps = {
  row: SubmissionRow;
  reports: SubmissionAnalyzerReport[];
  ci: SubmissionCaseInfos | undefined;
  multi: boolean;
  observableCount: number;
  noAnalyzersRan: boolean;
  verdictHex?: string;
  aiAssessment?: AiAssessment | null;
  narration?: CaseNarration | null;
  onSeeAll: () => void;
  /** Opens the Watcher tab; the preview is left out without it. */
  onOpenWatcher?: () => void;
  /** A reporter sees what to do and the plain summary, not scores, analyzers or classifier detail. */
  reporterView?: boolean;
};

export function OverviewTab({ row, reports, ci, multi, observableCount, noAnalyzersRan, verdictHex, aiAssessment, narration, onSeeAll, onOpenWatcher, reporterView }: OverviewTabProps) {
  // Highest-risk successful analyzers above "Low risk": a failed run carries no verdict signal.
  const topRisks = React.useMemo(
    () =>
      reports
        .filter((r) => reportSucceeded(r) && getRiskTone(r.score).label !== "Low risk")
        .sort((a, b) => normalizeScore(b.score) - normalizeScore(a.score))
        .slice(0, 3),
    [reports]
  );
  const hasAi = !!ci && [ci.classification_ai, ci.score_ai, ci.confidence_ai, ci.category_ai].some((v) => v != null && v !== "");
  const aiUnclassified = !!ci && ci.score_ai === 0 && ci.confidence_ai === 0;
  // Nothing ran, so nothing was computed: the API's 0 is a default, not a measurement.
  const score = noAnalyzersRan ? null : ci?.score;
  const confidence = noAnalyzersRan ? null : ci?.confidence;

  // what the submission is: shown to everyone, so a reporter can tell which one the advice is about
  const subject = (
    <>
    {multi ? (
      <Section title="Summary">
        <Typography variant="body2">{row.artifact || "—"}</Typography>
        {observableCount > 0 ? (
          <Typography variant="caption" color="text.secondary" sx={{ display: "block", mt: 0.5 }}>
            {observableCount} observable{observableCount !== 1 ? "s" : ""}
          </Typography>
        ) : null}
      </Section>
    ) : (
      <Section title={String(row.type).toUpperCase() === "MAIL" ? "Subject" : "Artifact"}>
        <Stack direction="row" spacing={0.5}
          sx={{ alignItems: "flex-start", p: 1.25, borderRadius: 1, bgcolor: "action.hover", border: 1, borderColor: "divider" }}>
          <Typography variant="body2" sx={{ flex: 1, minWidth: 0, fontFamily: monoStack, wordBreak: "break-all" }}>
            {row.artifact || "—"}
          </Typography>
          {row.artifact ? <CopyIconButton text={row.artifact} title="Copy artifact" /> : null}
        </Stack>
      </Section>
    )}
    </>
  );

  if (reporterView) {
    return (
      <Stack>
        <Section title="What to do">
          <Typography variant="body2">{adviceFor(row.result, row.status)}</Typography>
        </Section>
        <CaseNarrationSection narration={narration} plain />
        {subject}
        {row.mail_preview_url ? (
          <Section title="Email preview">
            <MailPreview url={row.mail_preview_url} variant="full" alt={`Preview of email for case ${row.id}`} />
          </Section>
        ) : null}
      </Stack>
    );
  }

  return (
    <Stack>
      <Box sx={{ px: 2.25, pt: 2, display: "grid", gridTemplateColumns: "1fr 1fr", gap: 2.5 }}>
        <Stat label="Score" value={score != null ? `${score}/10` : null} pct={normalizeScore(score)} hex={verdictHex} />
        <Stat label="Confidence" value={confidence != null ? `${confidence}%` : null} pct={Math.min(100, confidence ?? 0)} hex={verdictHex} />
      </Box>

      {noAnalyzersRan ? (
        <Box sx={{ px: 2.25, pt: 2 }}>
          <Typography variant="body2" color="text.secondary">
            No analyzers ran for this submission.
          </Typography>
        </Box>
      ) : null}

      {topRisks.length > 0 ? (
        <Section title="Highest-risk results">
          <Stack component="ul" spacing={1} sx={{ m: 0, p: 0, listStyle: "none" }}>
            {topRisks.map((r) => {
              const tone = getRiskTone(r.score);
              return (
                <Stack component="li" key={r.id} direction="row" spacing={1.5} sx={{ alignItems: "center", minWidth: 0 }}>
                  <Box sx={{ flex: 1, minWidth: 0 }}>
                    <Typography variant="body2" sx={{ fontWeight: 650 }}>{r.analyzer_name || "Unknown analyzer"}</Typography>
                    {r.target?.value ? (
                      <Typography variant="caption" color="text.secondary" noWrap title={r.target.value}
                        sx={{ display: "block", fontFamily: monoStack }}>
                        {r.target.value}
                      </Typography>
                    ) : null}
                  </Box>
                  <RiskChip label={tone.label} tone={riskPalette(r.score)} />
                </Stack>
              );
            })}
          </Stack>
          <Button size="small" onClick={onSeeAll} sx={{ mt: 1.25 }}>
            See all {reports.length} in Analysis
          </Button>
        </Section>
      ) : null}

      <AllowListSection reports={reports} />
      {onOpenWatcher ? <WatcherPreview caseId={row.id} onOpen={onOpenWatcher} /> : null}

      {ci ? (
        <Section title="Sources">
          <Stack spacing={1.5}>
            <Box>
              <Typography variant="caption" color="text.secondary" sx={{ display: "block", mb: 0.5 }}>Verdict</Typography>
              {/* Plain text: the header chip and the stat blocks already show the verdict, score and confidence. */}
              <Typography variant="body2">
                {prettyResult(String(ci.classification ?? "").toUpperCase() as SubmissionResult)}
              </Typography>
            </Box>
            {!aiAssessment && hasAi ? (
              <Box>
                <Typography variant="caption" color="text.secondary" sx={{ display: "block", mb: 0.5 }}>AI classifier</Typography>
                {aiUnclassified ? (
                  <Typography variant="body2" color="text.secondary">Not classified</Typography>
                ) : (
                  <Stack direction="row" useFlexGap spacing={0.75} sx={{ flexWrap: "wrap" }}>
                    {[
                      ci.classification_ai ? plainWords(String(ci.classification_ai)) : null,
                      `Score ${ci.score_ai ?? "—"}`,
                      `Confidence ${ci.confidence_ai ?? "—"}%`,
                      ci.category_ai ? plainWords(String(ci.category_ai)) : null,
                    ].filter((l): l is string => !!l).map((label) => (
                      <Chip key={label} size="small" label={label} variant="outlined" sx={{ typography: "caption" }} />
                    ))}
                  </Stack>
                )}
              </Box>
            ) : null}
          </Stack>
        </Section>
      ) : null}

      <CaseNarrationSection narration={narration} />

      {aiAssessment ? <AiAssessmentSection assessment={aiAssessment} /> : null}

      {subject}

      {row.mail_preview_url ? (
        <Section title="Email preview">
          <MailPreview url={row.mail_preview_url} variant="full" alt={`Preview of email for case ${row.id}`} />
        </Section>
      ) : null}
    </Stack>
  );
}
