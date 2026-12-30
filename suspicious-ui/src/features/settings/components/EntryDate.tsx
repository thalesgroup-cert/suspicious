import { Typography } from "@mui/material";
import type { SxProps, Theme } from "@mui/material/styles";
import { fmtDate, fmtDateTime } from "@/shared/lib/scoreUtils";

/** "<label> <date>[ by <user>]" as a time element; nothing for a missing or unparseable timestamp so "Invalid Date" never shows. */
export function EntryDate({ iso, label, by, withTime, sx }: { iso?: string; label: string; by?: string | null; withTime?: boolean; sx?: SxProps<Theme> }) {
  if (!iso) return null;
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return null;
  return (
    <Typography
      component="time"
      variant="caption"
      color="text.secondary"
      dateTime={iso}
      title={fmtDateTime(iso)}
      sx={sx}
    >
      {label} {withTime ? fmtDateTime(iso) : fmtDate(iso)}{by ? ` by ${by}` : ""}
    </Typography>
  );
}
