import { Box, Link as MuiLink, Stack, Typography } from "@mui/material";
import { Link as RouterLink } from "react-router";

import { Kpi, Line } from "./KpiTrendPanels";
import { SoftCard } from "./SoftCard";
import type { Reassessment } from "@/features/dashboard/api";
import { plural } from "@/features/dashboard/format";

const LABELS: Record<string, string> = { SAFE: "Safe", INCONCLUSIVE: "Inconclusive", SUSPICIOUS: "Suspicious", DANGEROUS: "Dangerous" };
const label = (v: string) => LABELS[v.toUpperCase()] ?? (v || "?");

/**
 * Cases analysed again after they were finalised (living verdict): how many, how many would change, and the
 * ones whose verdict was raised. Shown only once the feature has looked at a case.
 */
export default function ReassessmentPanel({ reassessment: r }: { reassessment: Reassessment }) {
  return (
    <Box sx={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(200px, 1fr))", gap: 2, height: "100%" }}>
      <Kpi title="Analysed again" value={r.rechecked}>
        <Line>{plural(r.rechecked, "case")} looked at again after the first verdict</Line>
      </Kpi>

      <Kpi title="Found a different verdict" value={r.would_change}>
        <Line>{r.would_change > 0 ? "In log mode nothing is applied" : "The first verdicts held"}</Line>
      </Kpi>

      <Kpi title="Verdict raised" value={r.escalated}>
        <Line>{r.escalated > 0 ? "Applied, and the reporter was told" : "None raised"}</Line>
      </Kpi>

      <SoftCard title="Latest raised">
        {r.recent.length === 0 ? (
          <Typography variant="body2" color="text.secondary">Nothing yet</Typography>
        ) : (
          <Stack component="ul" spacing={0.5} sx={{ listStyle: "none", m: 0, p: 0 }}>
            {r.recent.map((c) => (
              <Typography key={`${c.case_id}-${c.at}`} component="li" variant="body2">
                <MuiLink component={RouterLink} to={`/submissions?q=${c.case_id}&open=${c.case_id}`} underline="hover">
                  Case #{c.case_id}
                </MuiLink>
                {": "}
                {c.previous ? `${label(c.previous)} to ` : ""}
                {label(c.now)}
              </Typography>
            ))}
          </Stack>
        )}
      </SoftCard>
    </Box>
  );
}
