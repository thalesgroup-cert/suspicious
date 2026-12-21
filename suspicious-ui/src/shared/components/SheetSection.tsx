import * as React from "react";
import { Box, LinearProgress, Stack, Typography } from "@mui/material";
import { alpha } from "@mui/material/styles";

/** Building blocks shared by the case sheets (Submissions and Investigation drawers). */

export function Heading({ title, count }: { title: string; count?: string }) {
  return (
    <Stack direction="row" spacing={1} sx={{ alignItems: "baseline", minWidth: 0 }}>
      <Typography variant="subtitle2" component="h3" color="text.secondary">{title}</Typography>
      {count ? <Typography variant="caption" color="text.secondary">{count}</Typography> : null}
    </Stack>
  );
}

function SectionTitle({ children }: { children: React.ReactNode }) {
  return (
    <Typography variant="subtitle2" component="h3" color="text.secondary" sx={{ mb: 1 }}>
      {children}
    </Typography>
  );
}

/**
 * A titled block of a case sheet. A card by default (a border, rounded corners and the same margins everywhere), so the sections of
 * an Overview separate cleanly; `plain` drops the card for content that brings its own (the Watcher tab's domain cards).
 */
export function Section({ title, children, plain = false }: { title: string; children: React.ReactNode; plain?: boolean }) {
  if (plain) {
    return (
      <Box component="section" sx={{ px: 2.25, py: 2 }}>
        <SectionTitle>{title}</SectionTitle>
        {children}
      </Box>
    );
  }
  return (
    <Box
      component="section"
      sx={{
        mx: 2.25,
        mt: 1.5,
        p: 1.75,
        border: 1,
        borderColor: "divider",
        borderRadius: 2.5,
        bgcolor: (theme) => alpha(theme.palette.text.primary, theme.palette.mode === "dark" ? 0.04 : 0.02),
      }}
    >
      <SectionTitle>{title}</SectionTitle>
      {children}
    </Box>
  );
}

export function Stat({ label, value, pct, hex }: { label: string; value: string | null; pct: number; hex?: string }) {
  return (
    <Box>
      <Typography variant="caption" color="text.secondary" sx={{ display: "block" }}>{label}</Typography>
      <Typography variant="h3" component="p" sx={{ my: 0.5 }}>{value ?? "—"}</Typography>
      {value != null ? (
        <LinearProgress
          variant="determinate"
          value={pct}
          aria-label={label}
          // Themes paint bars with their accent gradient; the verdict colour replaces it here.
          sx={hex ? {
            height: 4, borderRadius: 999, bgcolor: alpha(hex, 0.2),
            "& .MuiLinearProgress-bar": { bgcolor: hex, backgroundImage: "none", boxShadow: "none" },
          } : { height: 4, borderRadius: 999 }}
        />
      ) : null}
    </Box>
  );
}
