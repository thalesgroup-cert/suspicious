import * as React from "react";

export type AnalysisOpen = { groups: Record<string, boolean>; rows: Record<number, boolean> };
export const NONE_OPEN: AnalysisOpen = { groups: {}, rows: {} };

/** Expansion held by a drawer, per case, so it survives leaving the Analysis tab (the panel unmounts); another case, or a reopen, starts from the defaults. */
export function useAnalysisOpen(caseId: number | string | null | undefined, drawerOpen = true) {
  const [byCase, setByCase] = React.useState<Record<string, AnalysisOpen>>({});
  // Closing the drawer starts the next opening from the defaults.
  if (!drawerOpen && Object.keys(byCase).length) setByCase({});
  const key = String(caseId);
  return {
    openState: byCase[key] ?? NONE_OPEN,
    onOpenState: (next: AnalysisOpen) => setByCase((all) => ({ ...all, [key]: next })),
  };
}
