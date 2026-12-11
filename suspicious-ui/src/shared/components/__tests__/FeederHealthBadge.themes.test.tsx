import { describe, it, expect, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import { ThemeProvider } from "@mui/material/styles";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { themes, type ThemeName } from "@/styles/themes";

vi.mock("@/features/settings/api", () => ({ getFeederHealth: vi.fn() }));

import { getFeederHealth } from "@/features/settings/api";
import FeederHealthBadge from "@/shared/components/FeederHealthBadge";

const stale = {
  online: true, stale: true, stale_seconds: 600, last_successful_poll: 1, emails_processed_total: 0,
  errors_total: 0, checks: { imap: { ok: true, configured: 1, healthy: 1, last_ok: {} }, minio: { ok: true, last_ok: 1 } },
  checked_at: 1, error: null,
};

// These themes override MuiChip.root with their own fill and text colour.
const OVERRIDING: ThemeName[] = ["cyber", "metal", "future", "high_contrast", "sunrise", "valentine"];

function rgb(css: string) {
  const el = document.createElement("div");
  el.style.color = css;
  document.body.appendChild(el);
  const out = getComputedStyle(el).color;
  el.remove();
  return out;
}

describe("FeederHealthBadge keeps its tone under themes that restyle chips", () => {
  for (const name of OVERRIDING) {
    it(`${name}: Stale is the theme's warning fill with its label colour`, async () => {
      vi.mocked(getFeederHealth).mockResolvedValue(stale);
      const theme = themes[name];
      render(
        <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
          <ThemeProvider theme={theme}>
            <FeederHealthBadge />
          </ThemeProvider>
        </QueryClientProvider>,
      );
      const chip = (await waitFor(() => screen.getByText(/Feeder: Stale/i))).closest(".MuiChip-root") as HTMLElement;
      // MUI fades the chip colours, so wait for the final value. The expected values are worked out
      // first: rgb() touches the DOM, and waitFor re-runs on every DOM change.
      const fill = rgb(theme.palette.warning.main);
      const label = rgb(theme.palette.warning.contrastText);
      await waitFor(() => {
        const style = getComputedStyle(chip);
        expect(style.backgroundColor).toBe(fill);
        expect(style.color).toBe(label);
      });
    });
  }
});
