import { useQuery } from "@tanstack/react-query";

import { getAboutDomains } from "@/features/submissions/api";

/** What Watcher knows about the domains of a case; one request per case, shared by the button, the tab and the Overview preview. */
export function useAboutDomains(caseId: number | undefined) {
  return useQuery({
    queryKey: ["aboutDomains", caseId],
    queryFn: () => getAboutDomains(caseId as number),
    enabled: typeof caseId === "number" && Number.isFinite(caseId),
    retry: false,
    staleTime: 5 * 60 * 1000,
  }).data;
}

/** True when the Watcher tab has something to show: both connectors on and at least one domain of the case known to Watcher. */
export function useWatcherTab(caseId: number | undefined): { show: boolean; count: number } {
  const data = useAboutDomains(caseId);
  const count = data?.enabled ? data.indicators.length : 0;
  return { show: count > 0, count };
}
