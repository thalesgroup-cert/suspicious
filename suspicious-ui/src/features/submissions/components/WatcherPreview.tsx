import { Box, Button, Stack, Typography } from "@mui/material";

import { useAboutDomains } from "@/features/submissions/useAboutDomains";
import { Section } from "@/shared/components/SheetSection";
import { monoStack } from "@/styles/themes";

const SHOWN = 3;

/**
 * The Overview preview of the Watcher tab: how many domains of the case Watcher knows, the first few with their sentence, and a
 * button to the tab. Nothing when the Watcher connectors are off or Watcher knows none of the domains.
 */
export function WatcherPreview({ caseId, onOpen }: { caseId: number; onOpen: () => void }) {
  const data = useAboutDomains(caseId);
  if (!data?.enabled || data.indicators.length === 0) return null;
  const total = data.indicators.length;
  return (
    <Section title="Watcher">
      <Typography variant="body2" color="text.secondary" sx={{ mb: 1 }}>
        {total} domain{total === 1 ? "" : "s"} of this submission {total === 1 ? "is" : "are"} known to Watcher.
      </Typography>
      <Stack component="ul" spacing={0.75} sx={{ m: 0, p: 0, listStyle: "none" }}>
        {data.indicators.slice(0, SHOWN).map((indicator) => (
          <Box component="li" key={indicator.domain}>
            <Typography variant="body2" sx={{ fontWeight: 700, fontFamily: monoStack, fontSize: 12, overflowWrap: "anywhere" }}>
              {indicator.domain}
            </Typography>
            <Typography variant="caption" color="text.secondary">{indicator.lines[0]}</Typography>
          </Box>
        ))}
      </Stack>
      <Button size="small" onClick={onOpen} sx={{ mt: 1, textTransform: "none", px: 0 }}>
        {total > SHOWN ? `See all ${total} in the Watcher tab` : "Open the Watcher tab"}
      </Button>
    </Section>
  );
}
