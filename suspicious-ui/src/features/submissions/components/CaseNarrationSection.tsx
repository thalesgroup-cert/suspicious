import { Typography } from "@mui/material";
import type { CaseNarration } from "@/features/submissions/api";
import { Section } from "@/shared/components/SheetSection";

/** The AI-written summary of the case (ai_narration). Plain text only: model output is never rendered as markup. */
export function CaseNarrationSection({ narration }: { narration?: CaseNarration | null }) {
  if (!narration?.text) return null;
  const when = Date.parse(narration.generated_at);
  return (
    <Section title="AI summary">
      <Typography variant="caption" color="text.secondary" sx={{ display: "block", mb: 0.75 }}>
        AI-written summary, checked against the verdict · model {narration.model || "unknown"}
        {Number.isNaN(when) ? "" : ` · generated ${new Date(when).toLocaleString()}`}
      </Typography>
      <Typography variant="body2" sx={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>
        {narration.text}
      </Typography>
    </Section>
  );
}
