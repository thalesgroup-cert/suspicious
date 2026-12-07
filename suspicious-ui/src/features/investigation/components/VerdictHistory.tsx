import { Stack, Typography } from "@mui/material";

import type { VerdictHistoryEntry } from "@/features/investigation/api";
import { Section } from "@/shared/components/SheetSection";

const REASONS: Record<string, string> = {
  initial: "First analysis",
  recheck: "Analysed again",
  recovery: "AI analysis completed",
  analyst: "Analyst decision",
  challenge: "Challenge",
};

const titled = (v: string) => (v ? v.charAt(0) + v.slice(1).toLowerCase() : "Unknown");

function when(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
}

/** Every verdict the case has had, oldest first. Shown only once there is more than the first analysis. */
export default function VerdictHistory({ entries }: { entries: VerdictHistoryEntry[] }) {
  return (
    <Section title="Verdict history">
      <Stack component="ol" spacing={0.75} sx={{ listStyle: "none", m: 0, p: 0 }}>
        {entries.map((e) => (
          <Typography key={`${e.at}-${e.reason}`} component="li" variant="body2">
            <strong>{titled(e.classification)}</strong>
            {e.previous ? ` (was ${titled(e.previous)})` : ""}
            {" · "}
            {REASONS[e.reason] ?? e.reason}
            {" · "}
            <Typography component="span" variant="body2" color="text.secondary">{when(e.at)}</Typography>
          </Typography>
        ))}
      </Stack>
    </Section>
  );
}
