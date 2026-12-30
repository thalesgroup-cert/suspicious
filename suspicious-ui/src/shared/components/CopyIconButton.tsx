import * as React from "react";
import { IconButton, Tooltip } from "@mui/material";
import ContentCopyOutlined from "@mui/icons-material/ContentCopyOutlined";
import { enqueueSnackbar } from "notistack";

export function CopyIconButton({ text, title = "Copy" }: { text: string; title?: string }) {
  return (
    <Tooltip title={title}>
      <IconButton
        size="small"
        onClick={async (e) => {
          e.stopPropagation();
          try {
            await navigator.clipboard.writeText(text);
          } catch {
            // Insecure origin or denied permission.
            enqueueSnackbar("Could not copy.", { variant: "warning" });
          }
        }}
      >
        <ContentCopyOutlined fontSize="small" />
      </IconButton>
    </Tooltip>
  );
}
