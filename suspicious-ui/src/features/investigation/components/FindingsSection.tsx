import { Alert, Box, Button, Stack, Typography } from "@mui/material";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";

import { getFindings, setFindingReview, type Finding } from "@/features/investigation/api";
import { Section } from "@/shared/components/SheetSection";
import { monoStack } from "@/styles/themes";

const PLACES: Record<string, string> = {
  link: "Link", form: "Form", refresh: "Page refresh", frame: "Frame", from: "From", "reply-to": "Reply-To",
  "return-path": "Return-Path", sender: "Sender", subject: "Subject", text: "Text", attachment: "Attachment",
  html: "HTML", image: "Image", css: "Style",
  "x-originating-ip": "Sender's address", "user-agent": "User-Agent", "message-id": "Message-ID",
  "attachment-name": "Attachment name", qr: "QR code", received: "Received", calendar: "Invitation",
};
const GROUPS = [["analyze", "For analysis"], ["record", "Recorded only"], ["rejected", "Rejected"]] as const;

const place = (p: string) => PLACES[p] ?? p;
const SHOWN = 20; // per group: a newsletter holds hundreds of values

/** What the extractor found in the mail, for an analyst to say whether each value is a real one of its type.
 *  Values come from the mail: plain text only, never links. */
export function FindingsSection({ caseId, canEdit }: { caseId: number; canEdit: boolean }) {
  const qc = useQueryClient();
  const [whole, setWhole] = useState<string[]>([]);
  const key = ["findings", caseId];
  const { data: rows, error } = useQuery({ queryKey: key, queryFn: () => getFindings(caseId) });
  const mark = useMutation({
    mutationFn: ({ id, real }: { id: number; real: boolean | null }) => setFindingReview(caseId, id, real),
    // shown at once, and no button is disabled meanwhile: a disabled button loses the keyboard focus
    onMutate: async ({ id, real }) => {
      await qc.cancelQueries({ queryKey: key });
      qc.setQueryData<Finding[]>(key, (old) => old?.map((f) => (f.id === id ? { ...f, real } : f)));
    },
    onSettled: () => qc.invalidateQueries({ queryKey: key }),
  });
  const status = (error as { response?: { status?: number } } | null)?.response?.status;
  if (!rows && error && status !== 403 && status !== 404) {
    return (
      <Section title="Found in this mail">
        <Alert severity="warning" sx={{ py: 0.5 }}>Could not load the values found in this mail.</Alert>
      </Section>
    );
  }
  if (!rows?.length) return null;

  const answer = (f: Finding, real: boolean, label: string) => (
    <Button size="small" variant={f.real === real ? "contained" : "outlined"} aria-pressed={f.real === real}
      aria-label={`${label}: ${f.value}`} sx={{ textTransform: "none" }}
      onClick={() => mark.mutate({ id: f.id, real: f.real === real ? null : real })}>
      {label}
    </Button>
  );
  const line = (f: Finding) => (
    <Stack key={f.id} component="li" direction={{ xs: "column", sm: "row" }} spacing={1}
      sx={{ alignItems: { sm: "center" }, justifyContent: "space-between" }}>
      <Box sx={{ minWidth: 0 }}>
        <Typography variant="body2" sx={{ fontFamily: monoStack, overflowWrap: "anywhere", maxHeight: "4.5em", overflow: "auto" }}>
          {f.value}
        </Typography>
        <Stack direction="row" spacing={1} useFlexGap sx={{ flexWrap: "wrap", color: "text.secondary" }}>
          <Typography variant="caption">{f.kind}</Typography>
          <Typography variant="caption">{f.places.map(place).join(", ")}</Typography>
          {f.reason ? <Typography variant="caption">{`Rejected: ${f.reason}`}</Typography> : null}
        </Stack>
      </Box>
      {canEdit ? (
        <Stack direction="row" spacing={0.5} sx={{ flexShrink: 0 }}>
          {answer(f, true, "Real")}
          {answer(f, false, "Not real")}
        </Stack>
      ) : f.real !== null ? (
        <Typography variant="caption" sx={{ flexShrink: 0 }}>{f.real ? "Marked real" : "Marked not real"}</Typography>
      ) : null}
    </Stack>
  );
  const list = (decision: string, items: Finding[]) => (
    <>
      <Stack component="ul" spacing={1} sx={{ m: 0, mt: 0.5, p: 0, listStyle: "none" }}>
        {(whole.includes(decision) ? items : items.slice(0, SHOWN)).map(line)}
      </Stack>
      {items.length > SHOWN && !whole.includes(decision) ? (
        <Button size="small" sx={{ mt: 0.5, textTransform: "none" }} onClick={() => setWhole([...whole, decision])}>
          {`Show all ${items.length}`}
        </Button>
      ) : null}
    </>
  );

  return (
    <Section title="Found in this mail">
      <Stack spacing={1.25}>
        <Box>
          <Typography variant="body2">{`${rows.filter((f) => f.real !== null).length} of ${rows.length} judged`}</Typography>
          <Typography variant="caption" color="text.secondary">
            Is each a real value of its type? This is not about whether it is harmful.
          </Typography>
        </Box>
        {error ? <Alert severity="warning" sx={{ py: 0.5 }}>Could not reload the values found in this mail.</Alert> : null}
        {mark.isError ? <Alert severity="warning" sx={{ py: 0.5 }}>Could not save the mark.</Alert> : null}
        {GROUPS.map(([decision, title]) => {
          const items = rows.filter((f) => f.decision === decision);
          if (!items.length) return null;
          return decision === "analyze" ? (
            <Box key={decision}>
              <Typography variant="subtitle2">{title}</Typography>
              {list(decision, items)}
            </Box>
          ) : (
            <details key={decision}>
              <Typography component="summary" variant="subtitle2" sx={{ cursor: "pointer" }}>{`${title} (${items.length})`}</Typography>
              {list(decision, items)}
            </details>
          );
        })}
      </Stack>
    </Section>
  );
}
