import { useState } from "react";
import { Box, Button, Divider, Popover, Stack, Typography } from "@mui/material";
import { InfoOutlined } from "@mui/icons-material";

import type { AboutDomain as AboutDomainRow, AboutDomainFact } from "@/features/submissions/api";
import { useAboutDomains } from "@/features/submissions/useAboutDomains";

const DETAIL_LABELS: Record<string, string> = {
  registrar: "Registrar",
  domain_created_at: "Registered",
  domain_expiry: "Expires",
  ip: "IP address",
  web_status: "Web status",
  takedown_request: "Takedown requested",
  legal_team: "With the legal team",
  blocking_request: "Blocking requested",
  udrp_status: "UDRP",
};

const KIND_TITLE: Record<AboutDomainFact["kind"], string> = {
  monitored: "Monitored by Watcher",
  legitimate: "Legitimate domain",
  detection: "Look-alike detection",
};

function factRows(fact: AboutDomainFact): [string, string][] {
  const rows: [string, string][] = [];
  if (fact.kind === "monitored") {
    rows.push(["Rating", fact.rating ? `${fact.rating}: ${fact.rating_label ?? ""}` : "Not rated"]);
    for (const [key, value] of Object.entries(fact.details ?? {})) {
      rows.push([DETAIL_LABELS[key] ?? key, value === true ? "Yes" : String(value)]);
    }
  } else if (fact.kind === "detection") {
    rows.push(["Status", fact.status ?? ""]);
    if (fact.source) rows.push(["Detected by", fact.source]);
    if (fact.corporate) rows.push(["Imitates", fact.corporate]);
  }
  return rows;
}

/** What Watcher holds on a domain, as small tables: for analysts only (the caller decides). */
export function FactDetails({ facts }: { facts: AboutDomainFact[] }) {
  return (
    <Stack spacing={0.75} sx={{ mt: 1 }}>
      {facts.map((fact, j) => {
        const rows = factRows(fact);
        return (
          <Box key={`${fact.kind}-${j}`}>
            <Typography variant="caption" color="text.secondary" sx={{ fontWeight: 800, textTransform: "uppercase", fontSize: 10 }}>
              {KIND_TITLE[fact.kind]}
            </Typography>
            {rows.length ? (
              <Box component="dl" sx={{ m: 0, display: "grid", gridTemplateColumns: "auto 1fr", columnGap: 1.5, rowGap: 0.25 }}>
                {rows.map(([k, v]) => (
                  <Box key={k} sx={{ display: "contents" }}>
                    <Typography component="dt" variant="caption" color="text.secondary">{k}</Typography>
                    <Typography component="dd" variant="caption" sx={{ m: 0 }}>{v}</Typography>
                  </Box>
                ))}
              </Box>
            ) : null}
          </Box>
        );
      })}
    </Stack>
  );
}

/** The content of the panel for the domains of one row group: sentences for everyone, details for an analyst. */
function AboutDomainContent({ rows, elevated }: { rows: AboutDomainRow[]; elevated: boolean }) {
  return (
    <Stack spacing={1.25} aria-label="About this domain">
      {rows.map((row, i) => (
        <Box key={row.domain}>
          {i > 0 ? <Divider sx={{ mb: 1.25 }} /> : null}
          <Typography variant="body2" sx={{ fontWeight: 700, fontSize: 12.5 }}>
            {row.domain}
          </Typography>
          {row.lines.map((line) => (
            <Typography key={line} variant="body2" sx={{ fontSize: 12.5, mt: 0.5 }}>
              {line}
            </Typography>
          ))}
          {elevated && row.details?.length ? <FactDetails facts={row.details} /> : null}
        </Box>
      ))}
    </Stack>
  );
}

function PanelButton({ label, rows, elevated, name }: { label: string; rows: AboutDomainRow[]; elevated: boolean; name?: string }) {
  const [anchor, setAnchor] = useState<HTMLElement | null>(null);
  return (
    <>
      <Button
        size="small"
        variant="outlined"
        startIcon={<InfoOutlined sx={{ fontSize: 14 }} />}
        aria-label={name}
        onClick={(e) => setAnchor(e.currentTarget)}
        sx={{ alignSelf: "flex-start", height: 22, fontSize: 10.5, fontWeight: 700, textTransform: "none", py: 0, px: 0.75 }}
      >
        {label}
      </Button>
      <Popover open={!!anchor} anchorEl={anchor} onClose={() => setAnchor(null)} slotProps={{ paper: { sx: { maxWidth: 420, p: 1.5 } } }}>
        <AboutDomainContent rows={rows} elevated={elevated} />
      </Popover>
    </>
  );
}

export interface AboutDomainProps {
  submissionId: number;
  /** The ids of the URLs of this group: the panel shows only what concerns them. */
  urlIds: number[];
}

/**
 * "About this domain" for a group of URLs: a small button that exists only when both Watcher connectors are on and Watcher knows
 * a domain of the group. Everyone sees plain sentences; an analyst also gets the details.
 */
export function AboutDomain({ submissionId, urlIds }: AboutDomainProps) {
  const data = useAboutDomains(submissionId);
  if (!data?.enabled) return null;
  const rows = data.domains.filter((d) => d.url_ids.some((id) => urlIds.includes(id)));
  if (rows.length === 0) return null;
  return <PanelButton label="About this domain" name="About this domain" rows={rows} elevated={data.elevated} />;
}
