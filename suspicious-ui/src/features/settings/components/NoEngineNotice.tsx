import { Alert, Link } from "@mui/material";
import { useQuery } from "@tanstack/react-query";
import { Link as RouterLink } from "react-router";
import { getMe, type Me } from "@/api/auth";
import { can } from "@/api/permissions";
import { getHasAnalysisEngine } from "./connectors";

/** Tells an admin that no analyzer will run, which is how a platform-only install starts. */
export function NoEngineNotice() {
  const me = useQuery<Me>({ queryKey: ["me"], queryFn: getMe, retry: false }).data;
  const engine = useQuery({
    // Under "enabledConnectors" so enabling a connector refreshes it.
    queryKey: ["enabledConnectors", "analysisEngine"],
    queryFn: getHasAnalysisEngine,
    enabled: can(me, "manage_settings"),
  });
  if (engine.data !== false) return null;
  return (
    <Alert severity="warning">
      No analysis engine is enabled, so submissions are not analyzed. Enable one in{" "}
      <Link component={RouterLink} to="/settings/connectors">Connectors</Link>.
    </Alert>
  );
}
