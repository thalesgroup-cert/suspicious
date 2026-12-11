import { Box, Chip, Stack, Typography } from "@mui/material";

import type { AboutIndicator } from "@/features/submissions/api";
import { FactDetails } from "@/features/submissions/components/AboutDomain";
import { useAboutDomains } from "@/features/submissions/useAboutDomains";
import { Section } from "@/shared/components/SheetSection";
import { monoStack } from "@/styles/themes";

const SOURCE_LABEL: Record<AboutIndicator["sources"][number]["kind"], string> = {
  url: "Link",
  domain: "Domain in the mail",
  sender: "Sender",
};

function IndicatorCard({ indicator, elevated }: { indicator: AboutIndicator; elevated: boolean }) {
  return (
    <Box
      component="li"
      sx={{ listStyle: "none", border: 1, borderColor: "divider", borderRadius: 2, p: 1.5, bgcolor: "action.hover" }}
    >
      <Typography variant="body2" sx={{ fontWeight: 700, fontFamily: monoStack, fontSize: 12.5, overflowWrap: "anywhere" }}>
        {indicator.domain}
      </Typography>
      <Stack direction="row" useFlexGap spacing={0.5} sx={{ flexWrap: "wrap", mt: 0.75 }} aria-label="Where this domain appears">
        {indicator.sources.map((src, i) => (
          <Chip
            key={`${src.kind}-${src.value}-${i}`}
            size="small"
            variant="outlined"
            label={`${SOURCE_LABEL[src.kind]}: ${src.value}`}
            title={src.value}
            sx={{ height: 20, fontSize: 10.5, maxWidth: "100%", "& .MuiChip-label": { overflow: "hidden", textOverflow: "ellipsis" } }}
          />
        ))}
      </Stack>
      {indicator.lines.map((line) => (
        <Typography key={line} variant="body2" sx={{ fontSize: 12.5, mt: 0.75 }}>
          {line}
        </Typography>
      ))}
      {elevated && indicator.details?.length ? <FactDetails facts={indicator.details} /> : null}
    </Box>
  );
}

/** The Watcher tab: every domain of the case that Watcher knows, where it appears, and what Watcher says (details for analysts). */
export function WatcherFindings({ caseId }: { caseId: number }) {
  const data = useAboutDomains(caseId);
  if (!data?.enabled || data.indicators.length === 0) {
    return (
      <Section title="Watcher findings" plain>
        <Typography variant="body2" color="text.secondary">
          Watcher does not know any domain of this submission.
        </Typography>
      </Section>
    );
  }
  return (
    <Section title="Watcher findings" plain>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 1.25 }}>
        What Watcher, our external threat monitoring, knows about the domains of this submission
        {data.elevated ? ": the rating, registrar, dates, takedown and look-alike details are shown to analysts." : "."}
      </Typography>
      <Stack component="ul" spacing={1.25} sx={{ m: 0, p: 0 }} aria-label="Domains known to Watcher">
        {data.indicators.map((indicator) => (
          <IndicatorCard key={indicator.domain} indicator={indicator} elevated={data.elevated} />
        ))}
      </Stack>
    </Section>
  );
}
