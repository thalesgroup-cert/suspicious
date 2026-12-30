import { Box, Link, Typography } from "@mui/material";

import { FactList, type Fact } from "@/features/settings/components/FactList";
import { SetupGuide } from "@/features/settings/components/SetupGuide";
import { StatusLabel, connectorStatus } from "@/features/settings/components/StatusLabel";
import type { Connector } from "@/features/settings/components/connectors";
import { cleanDescription } from "@/features/settings/labels";
import { relativeTime, scheduleText } from "@/features/settings/connectorConfig";
import { useAccent } from "@/features/settings/useAccent";
import { visuallyHidden } from "@/shared/lib/a11y";

// A javascript: or data: URL from a connector manifest must never become a clickable href.
function safeHttpUrl(raw: string): string | null {
  try {
    const url = new URL(raw);
    return url.protocol === "http:" || url.protocol === "https:" ? url.href : null;
  } catch {
    return null;
  }
}

function health(c: Connector) {
  if (c.last_health_ok === null) return { tone: "neutral", label: "Not checked yet" } as const;
  return c.last_health_ok
    ? ({ tone: "ok", label: "Healthy" } as const)
    : ({ tone: "danger", label: "Unhealthy" } as const);
}

export function ConnectorOverview({ connector }: { connector: Connector }) {
  const accent = useAccent();
  const status = connectorStatus(connector);
  const h = health(connector);
  const docs = safeHttpUrl(connector.docs_url);
  const description = cleanDescription(connector.description);
  const items: Fact[] = [
    ...(description ? [{ key: "Description", value: description }] : []),
    { key: "Status", value: <StatusLabel tone={status.tone} label={status.label} /> },
    {
      key: "Health",
      value: (
        <Box>
          <StatusLabel tone={h.tone} label={h.label} />
          {connector.last_health_detail && (
            <Typography variant="body2" color="text.secondary">{connector.last_health_detail}</Typography>
          )}
        </Box>
      ),
    },
    ...(connector.breaker === "open" || connector.breaker === "half-open"
      ? [{
          key: "Circuit",
          value: (
            <Box>
              <Box>{connector.breaker === "open" ? "Circuit open: calls are paused" : "Circuit half-open: testing one call"}</Box>
              {/* Reported by whichever process saw it: say since when, so a stale report can be judged. */}
              {connector.breaker_since ? (
                <Typography variant="body2" color="text.secondary">Last reported {relativeTime(connector.breaker_since, new Date())}</Typography>
              ) : null}
            </Box>
          ),
        }]
      : []),
    { key: "Events", value: connector.events.length ? connector.events.join(", ") : "None" },
    {
      key: "Schedules",
      value: connector.schedules.length
        ? connector.schedules.map((s) => <Box key={s.name}>{`${s.name}: ${scheduleText(s.interval_seconds)}`}</Box>)
        : "None",
    },
    { key: "Author", value: connector.author || "Not provided" },
    { key: "Version", value: connector.version },
    {
      key: "Documentation",
      value: docs ? (
        <Link href={docs} target="_blank" rel="noopener noreferrer" underline="always" sx={{ color: accent.text }}>
          {docs}
          <Box component="span" sx={visuallyHidden}>{" "}(opens in a new tab)</Box>
        </Link>
      ) : (
        "Not provided"
      ),
    },
  ];
  return (
    <Box sx={{ display: "flex", flexDirection: "column", gap: 2 }}>
      <FactList items={items} />
      <SetupGuide
        key={connector.name}
        text={connector.setup_guide}
        open={!connector.enabled || connector.last_health_ok === false}
      />
    </Box>
  );
}
