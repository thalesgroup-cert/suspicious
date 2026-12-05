import { Box } from "@mui/material";

import { Kpi, Line } from "./KpiTrendPanels";
import type { DashboardSummary } from "@/features/dashboard/api";
import { duration, monthName, share } from "@/features/dashboard/format";

/** How fast and how hands-free triage was this month, next to last month's median. */
export default function TriagePanel({ summary: s }: { summary: DashboardSummary }) {
  const t = s.triage;
  const prevMonth = monthName(s.month === 1 ? 12 : s.month - 1);
  const prev = s.previous.triage;
  const vs = (now: number | null, before: number | null) =>
    now !== null && before !== null ? <Line>vs {prevMonth}: {duration(before)}</Line> : null;

  return (
    <Box
      sx={{
        display: "grid",
        gridTemplateColumns: "repeat(auto-fit, minmax(200px, 1fr))",
        gap: 2,
        height: "100%",
      }}
    >
      <Kpi title="Time to verdict" value={duration(t.time_to_verdict.median)}>
        {t.time_to_verdict.n > 0 ? <Line>9 in 10 within {duration(t.time_to_verdict.p90)}</Line> : <Line>No finished case yet</Line>}
        {vs(t.time_to_verdict.median, prev.time_to_verdict.median)}
      </Kpi>

      <Kpi title="Time to report" value={duration(t.time_to_report.median)}>
        <Line>{t.time_to_report.n > 0 ? "From the mail's own date to the report" : "No mail with a usable date"}</Line>
        {vs(t.time_to_report.median, prev.time_to_report.median)}
      </Kpi>

      <Kpi title="Handled without an analyst" value={share(t.handled_without_analyst, t.finished)}>
        <Line>{t.handled_without_analyst.toLocaleString()} of {t.finished.toLocaleString()} cases with a verdict</Line>
      </Kpi>

      <Kpi title="Challenged by reporters" value={share(t.challenged, t.finished)}>
        <Line>{t.challenged.toLocaleString()} of {t.finished.toLocaleString()} cases with a verdict</Line>
      </Kpi>

      <Kpi title="Campaigns" value={t.campaigns.count}>
        <Line>
          {t.campaigns.count > 0
            ? `${t.campaigns.cases.toLocaleString()} reports, the largest has ${t.campaigns.largest.toLocaleString()}`
            : "No campaign this month"}
        </Line>
      </Kpi>
    </Box>
  );
}
