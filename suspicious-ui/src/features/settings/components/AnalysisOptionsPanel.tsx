import { Alert, CircularProgress, Stack, Typography } from "@mui/material";
import { useQuery } from "@tanstack/react-query";

import { fetchAnalysisOptions, resetAnalysisOption, saveAnalysisOption } from "@/features/settings/api";
import { InnerCard } from "@/features/settings/components/cards";
import { OptionRow, type OptionStore } from "@/features/settings/components/OptionRow";
import { useDirtyOptions, useReportUnsaved } from "@/features/settings/unsaved";

const QUERY_KEY = ["settings", "analysis_options"];
const ANALYSIS: OptionStore = {
  queryKey: QUERY_KEY,
  save: (key, value) => saveAnalysisOption(key, value),
  reset: (key) => resetAnalysisOption(key),
};

export function AnalysisOptionsPanel() {
  const query = useQuery({ queryKey: QUERY_KEY, queryFn: fetchAnalysisOptions, retry: false });
  const [dirty, onDirty] = useDirtyOptions();
  useReportUnsaved("analysis_options", dirty);

  if (query.isPending) return <CircularProgress aria-label="Loading analysis options" />;
  if (!query.data) return <Alert severity="error">Could not load the analysis options.</Alert>;

  const groups = [...new Set(query.data.map((o) => o.group))];
  return (
    <Stack spacing={2}>
      {groups.map((group) => (
        <InnerCard key={group} sx={{ p: 2 }}>
          <Typography variant="subtitle1" component="h3" sx={{ fontWeight: 800 }}>{group}</Typography>
          {query.data.filter((o) => o.group === group).map((o) => (
            <OptionRow key={o.key} option={o} onDirty={onDirty} store={ANALYSIS} />
          ))}
        </InnerCard>
      ))}
    </Stack>
  );
}
