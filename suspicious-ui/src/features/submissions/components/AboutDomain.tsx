import { useState } from "react";
import { Box, Button, Divider, Popover, Stack, Typography } from "@mui/material";
import { InfoOutlined } from "@mui/icons-material";
import { useQuery } from "@tanstack/react-query";

import { getAboutDomains, type AboutDomain as AboutDomainRow, type AboutDomainFact } from "@/features/submissions/api";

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

export interface AboutDomainProps {
  submissionId: number;
  /** The ids of the URLs of this group: the panel shows only what concerns them. */
  urlIds: number[];
}

/**
 * "About this domain": a small button that exists only when both Watcher connectors are on and Watcher knows a domain of the
 * group. Everyone sees plain sentences; an analyst also gets the details.
 */
export function AboutDomain({ submissionId, urlIds }: AboutDomainProps) {
  const [anchor, setAnchor] = useState<HTMLElement | null>(null);
  const { data } = useQuery({
    queryKey: ["aboutDomains", submissionId],
    queryFn: () => getAboutDomains(submissionId),
    retry: false,
    staleTime: 5 * 60 * 1000,
  });
  if (!data?.enabled) return null;
  const rows: AboutDomainRow[] = data.domains.filter((d) => d.url_ids.some((id) => urlIds.includes(id)));
  if (rows.length === 0) return null;

  return (
    <>
      <Button
        size="small"
        variant="outlined"
        startIcon={<InfoOutlined sx={{ fontSize: 14 }} />}
        onClick={(e) => {
          e.stopPropagation(); // the button sits in the header of an accordion
          setAnchor(e.currentTarget);
        }}
        onFocus={(e) => e.stopPropagation()}
        sx={{ height: 20, fontSize: 10.5, fontWeight: 700, textTransform: "none", py: 0, px: 0.75 }}
      >
        About this domain
      </Button>
      <Popover
        open={!!anchor}
        anchorEl={anchor}
        onClose={() => setAnchor(null)}
        onClick={(e) => e.stopPropagation()}
        slotProps={{ paper: { sx: { maxWidth: 420, p: 1.5 } } }}
      >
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
              {data.elevated && row.details?.length ? (
                <Stack spacing={0.75} sx={{ mt: 1 }}>
                  {row.details.map((fact, j) => {
                    const facts = factRows(fact);
                    return (
                      <Box key={`${fact.kind}-${j}`}>
                        <Typography variant="caption" color="text.secondary" sx={{ fontWeight: 800, textTransform: "uppercase", fontSize: 10 }}>
                          {KIND_TITLE[fact.kind]}
                        </Typography>
                        {facts.length ? (
                          <Box component="dl" sx={{ m: 0, display: "grid", gridTemplateColumns: "auto 1fr", columnGap: 1.5, rowGap: 0.25 }}>
                            {facts.map(([k, v]) => (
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
              ) : null}
            </Box>
          ))}
        </Stack>
      </Popover>
    </>
  );
}
