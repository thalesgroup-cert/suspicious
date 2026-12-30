import * as React from "react";
import { useQueryClient } from "@tanstack/react-query";

/**
 * Refetch a case's details when a list poll shows it moved on. The status stays out of the query key: a new key
 * has no data, and the open drawer would blank while it loads.
 */
export function useReloadOnStatusChange(key: string, id: number, status: string | undefined) {
  const qc = useQueryClient();
  const seen = React.useRef({ id, status });
  React.useEffect(() => {
    const last = seen.current;
    // no status means the case is not on the page: keep the last one seen
    if (last.id === id && status === undefined) return;
    seen.current = { id, status };
    if (last.id === id && last.status !== undefined && last.status !== status) {
      void qc.invalidateQueries({ queryKey: [key, id] });
    }
  }, [qc, key, id, status]);
}
