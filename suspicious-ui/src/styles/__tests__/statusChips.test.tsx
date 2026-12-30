import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { Button, Chip, ThemeProvider } from "@mui/material";
import { themes } from "@/styles/themes";
import { contrastRatio, flatten } from "@/shared/lib/contrast";

const COLOURS = ["success", "warning", "error", "info"] as const;
const OUTLINED = [...COLOURS, "primary", "secondary"] as const;

describe("status chips", () => {
  it("are readable on their own fill in every theme", () => {
    const wrong = Object.entries(themes).flatMap(([name, theme]) => {
      const { unmount } = render(
        <ThemeProvider theme={theme}>
          {COLOURS.map((c) => <Chip key={c} size="small" color={c} label={`Running ${c}`} />)}
        </ThemeProvider>,
      );
      const bad = COLOURS.flatMap((c) => {
        const chip = screen.getByText(`Running ${c}`).parentElement!;
        const style = getComputedStyle(chip);
        const fill = flatten(style.backgroundColor, theme.palette.background.paper);
        const ratio = contrastRatio(flatten(style.color, fill), fill);
        // A gradient would lie over the fill and is not in the sum above.
        return ratio >= 4.5 && style.backgroundImage === "none" ? [] : [`${name} ${c} ${ratio.toFixed(1)} ${style.backgroundImage.slice(0, 20)}`];
      });
      unmount();
      return bad;
    });
    expect(wrong).toEqual([]);
  });

  it("outlined coloured chips are readable on the page in every theme", () => {
    const wrong = Object.entries(themes).flatMap(([name, theme]) => {
      const { unmount } = render(
        <ThemeProvider theme={theme}>
          {OUTLINED.map((c) => <Chip key={c} size="small" variant="outlined" color={c} label={`Seen ${c}`} />)}
        </ThemeProvider>,
      );
      const bad = OUTLINED.flatMap((c) => {
        const style = getComputedStyle(screen.getByText(`Seen ${c}`).parentElement!);
        const fill = flatten(style.backgroundColor, theme.palette.background.paper);
        const ratio = contrastRatio(flatten(style.color, fill), fill);
        return ratio >= 4.5 ? [] : [`${name} ${c} ${ratio.toFixed(1)}`];
      });
      unmount();
      return bad;
    });
    expect(wrong).toEqual([]);
  });

  it("outlined primary buttons are readable on the page in every theme", () => {
    const wrong = Object.entries(themes).flatMap(([name, theme]) => {
      const { unmount } = render(
        <ThemeProvider theme={theme}><Button variant="outlined">Export</Button></ThemeProvider>,
      );
      const style = getComputedStyle(screen.getByRole("button"));
      const on = theme.palette.background.paper;
      const ratio = contrastRatio(flatten(style.color, on), on);
      unmount();
      return ratio >= 4.5 ? [] : [`${name} ${ratio.toFixed(1)}`];
    });
    expect(wrong).toEqual([]);
  });
});
