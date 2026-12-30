import * as React from "react";
import { Alert, Box, Button, CircularProgress, Stack, Typography } from "@mui/material";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import {
  fetchBrandingImages,
  resetBrandingImage,
  uploadBrandingImage,
  type BrandingImage,
} from "@/features/settings/api";
import { InnerCard } from "@/features/settings/components/cards";
import { fmtDateTime } from "@/shared/lib/scoreUtils";

const QUERY_KEY = ["settings", "branding"];
const MAX_BYTES = 1_048_576;
const ACCEPT = "image/png,image/jpeg,image/gif,image/webp";

const reason = (error: unknown) => (error as { response?: { data?: { error?: string } } } | null)?.response?.data?.error;

function ImageCard({ image }: { image: BrandingImage }) {
  const qc = useQueryClient();
  const [tooBig, setTooBig] = React.useState(false);
  const fileInput = React.useRef<HTMLInputElement>(null);
  const done = (next: BrandingImage) =>
    qc.setQueryData<BrandingImage[]>(QUERY_KEY, (all) => all?.map((i) => (i.slot === next.slot ? next : i)));
  const upload = useMutation({ mutationFn: (file: File) => uploadBrandingImage(image.slot, file), onSuccess: done });
  const reset = useMutation({ mutationFn: () => resetBrandingImage(image.slot), onSuccess: done });
  const busy = upload.isPending || reset.isPending;
  const failed = upload.error ?? reset.error;

  const choose = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = ""; // the same file can be chosen again
    if (!file) return;
    upload.reset();
    reset.reset();
    setTooBig(file.size > MAX_BYTES);
    if (file.size <= MAX_BYTES) upload.mutate(file);
  };

  const change = image.last_change;
  return (
    <InnerCard sx={{ p: 2 }}>
      <Stack spacing={1}>
        <div>
          <Typography variant="subtitle1" component="h3" sx={{ fontWeight: 800 }}>{image.label}</Typography>
          <Typography variant="body2" color="text.secondary">{image.help}</Typography>
        </div>
        {/* Mails put the logo on a dark header, so the preview does too: a white logo stays visible. */}
        <Box sx={{ bgcolor: "#242A75", borderRadius: 1, p: 2, minHeight: 80, display: "grid", placeItems: "center" }}>
          {image.image ? (
            <img src={image.image} alt={`Current ${image.label}`} style={{ maxWidth: "100%", maxHeight: 120 }} />
          ) : (
            <Typography variant="body2" sx={{ color: "#fff" }}>No image</Typography>
          )}
        </Box>
        <Stack direction="row" spacing={1}>
          {/* A real button that clicks the hidden input: a label styled as a button may ignore Enter or Space. */}
          <Button variant="outlined" size="small" disabled={busy} onClick={() => fileInput.current?.click()}>
            Upload image
            <input
              hidden
              ref={fileInput}
              type="file"
              // inside the button: its programmatic click must not bubble back and fire the button again
              onClick={(e) => e.stopPropagation()}
              accept={ACCEPT}
              aria-label={`Upload image for ${image.label}`}
              disabled={busy}
              onChange={choose}
            />
          </Button>
          <Button
            size="small"
            disabled={!image.uploaded || busy}
            onClick={() => {
              upload.reset();
              setTooBig(false);
              reset.mutate();
            }}
            aria-label={`Reset ${image.label} to default`}
          >
            Reset
          </Button>
        </Stack>
        <Typography variant="caption" color="text.secondary">
          PNG, JPEG, GIF or WebP, up to 1 MB. Resized to fit 600 by 400 pixels.
        </Typography>
        {change && (
          <Typography variant="caption" color="text.secondary">
            {change.reset ? "Reset" : "Changed"} by {change.user ?? "a deleted user"}, {fmtDateTime(change.at)}
          </Typography>
        )}
        {tooBig && <Alert severity="error">The file is larger than 1 MB.</Alert>}
        {failed && <Alert severity="error">{reason(failed) ?? "Could not save. Try again."}</Alert>}
      </Stack>
    </InnerCard>
  );
}

export function BrandingPanel() {
  const query = useQuery({ queryKey: QUERY_KEY, queryFn: fetchBrandingImages, retry: false });

  if (query.isPending) return <CircularProgress aria-label="Loading branding images" />;
  if (!query.data) {
    return <Alert severity="error">{reason(query.error) ?? "Could not load the images."}</Alert>;
  }
  return (
    <Stack spacing={2}>
      {query.data.map((image) => <ImageCard key={image.slot} image={image} />)}
    </Stack>
  );
}
