import { plainWords } from "@/features/submissions/utils";
import { Alert, Chip, Link, Stack, Table, TableBody, TableCell, TableHead, TableRow, Typography } from "@mui/material";
import { Link as RouterLink } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { getMe } from "@/api/auth";
import { can } from "@/api/permissions";
import type { AiAssessment } from "../api";
import { relativeTime } from "@/features/settings/connectorConfig";
import { Section } from "@/shared/components/SheetSection";

const TIER_MEANING = {
  high: "The model is confident",
  medium: "The model leans this way, check the evidence",
  low: "The model is unsure, rely on the other evidence",
} as const;

const TIER_LABEL = { high: "High", medium: "Medium", low: "Low" } as const;

/** A link only for those the campaign page lets in; a reporter sees the reference as text. */
function CampaignRef({ id }: { id: string }) {
  const me = useQuery({ queryKey: ["me"], queryFn: getMe, retry: false });
  return can(me.data, "view_stats") ? (
    <Link component={RouterLink} to={`/campaigns/${encodeURIComponent(id)}`}>{id}</Link>
  ) : (
    <>{id}</>
  );
}

const LABEL_ORDER = ["Dangerous", "Unwanted", "Safe"];

const labelLine = (labels: Record<string, number>) =>
  LABEL_ORDER.filter((c) => labels[c] > 0).map((c) => `${labels[c]} ${c}`).join(", ");

// Similarity is a raw number server-side; never print it, only the rows.
export function AiAssessmentSection({ assessment: a }: { assessment: AiAssessment }) {
  return (
    <Section title="AI model assessment">
    <Stack spacing={1}>
      <Stack direction="row" spacing={1} sx={{ alignItems: "center", flexWrap: "wrap" }} useFlexGap>
        <Typography variant="subtitle2">{a.result}</Typography>
        {a.sub_class && <Chip size="small" variant="outlined" label={plainWords(a.sub_class)} />}
        {a.tier ? (
          <Chip size="small" label={TIER_LABEL[a.tier]} />
        ) : (
          <Typography variant="caption" color="text.secondary">Confidence not calibrated</Typography>
        )}
      </Stack>
      {a.tier && (
        <Typography variant="body2">{TIER_MEANING[a.tier]}</Typography>
      )}
      {a.tier === "low" && a.runner_up && (
        <Typography variant="body2">Runner-up: {a.runner_up.result}</Typography>
      )}
      <Typography variant="caption" color="text.secondary">
        Model {a.model_version}{Number.isNaN(Date.parse(a.analysed_at)) ? "" : `, analyzed ${relativeTime(a.analysed_at, new Date())}`}. Reads the mail: {a.reads}.
      </Typography>
      {a.campaign && (
        <Typography variant="body2">
          Campaign <CampaignRef id={a.campaign.ref} />
          {`, ${a.campaign.size} ${a.campaign.size === 1 ? "mail" : "mails"}`}
        </Typography>
      )}
      {a.campaign?.labels && labelLine(a.campaign.labels) && (
        <Typography variant="body2">{`Labelled by analysts: ${labelLine(a.campaign.labels)}`}</Typography>
      )}
      {a.campaign?.members_disagree && <Alert severity="warning">Campaign members disagree</Alert>}
      {a.cross_check?.disagrees && <Alert severity="warning">AI disagrees with the evidence</Alert>}
      {a.cross_check && a.cross_check.facts.length > 0 && (
        <ul style={{ margin: 0, paddingLeft: "1.25rem" }}>
          {a.cross_check.facts.map((f, i) => (
            <li key={i}><Typography variant="body2" component="span">{f.text}</Typography></li>
          ))}
        </ul>
      )}
      {a.similar_cases.length > 0 && (
        <Table size="small" aria-label="Similar cases">
          <TableHead>
            <TableRow>
              <TableCell>Similar case</TableCell><TableCell>Label</TableCell><TableCell>Provenance</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {a.similar_cases.map((s, i) => (
              <TableRow key={s.case_id ?? i}>
                <TableCell>{s.case_id != null ? `#${s.case_id}` : "—"}</TableCell>
                <TableCell>{s.label ?? "—"}</TableCell>
                <TableCell>{s.provenance ?? "—"}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
    </Stack>
    </Section>
  );
}
