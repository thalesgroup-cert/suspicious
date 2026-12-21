import { Typography } from "@mui/material";
import type { CaseNarration } from "@/features/submissions/api";
import { Section } from "@/shared/components/SheetSection";

/** The AI-written summary of the case (ai_narration). Plain text only: model output is never rendered as markup. */
export function CaseNarrationSection({ narration, plain = false }: { narration?: CaseNarration | null; plain?: boolean }) {
  if (!narration?.text) return null;
  const when = Date.parse(narration.generated_at);
  return (
    <Section title="AI-written summary">
      <Typography variant="caption" color="text.secondary" sx={{ display: "block", mb: 0.75 }}>
        {plain
          ? "AI-written summary, not reviewed by an analyst"
          : `AI-written summary, checked against the verdict, not reviewed by an analyst · model ${narration.model || "unknown"}${Number.isNaN(when) ? "" : ` · generated ${new Date(when).toLocaleString()}`}`}
      </Typography>
      <Typography variant="body2" sx={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere", maxHeight: 320, overflow: "auto" }}>
        {narration.text}
      </Typography>
    </Section>
  );
}
