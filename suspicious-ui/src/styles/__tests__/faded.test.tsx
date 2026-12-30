import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Checkbox, Switch } from "@mui/material";
import { AppThemeProvider } from "@/styles/ThemeStore";
import { themes } from "@/styles/themes";
import { contrastRatio, flatten } from "@/shared/lib/contrast";

describe("faded and clashing colours", () => {
  it("disabled text is readable in every light theme", () => {
    const wrong = Object.entries(themes).filter(([, t]) => t.palette.mode === "light").flatMap(([name, t]) => {
      const { paper, default: page } = t.palette.background;
      const ratios = [paper, page].map((on) => contrastRatio(flatten(t.palette.text.disabled, on), on));
      return Math.min(...ratios) >= 4.5 ? [] : [`${name} ${Math.min(...ratios).toFixed(1)}`];
    });
    expect(wrong).toEqual([]);
  });

  it("Metal tells its primary actions from its destructive ones", () => {
    const { primary, error, background } = themes.metal.palette;
    expect(error.main).not.toBe(primary.main);
    expect(contrastRatio(error.main, background.paper)).toBeGreaterThanOrEqual(4.5);
  });

  it("High Contrast rings a focused switch and checkbox 3px wide", async () => {
    localStorage.setItem("suspicious.theme", "high_contrast");
    try {
      const user = userEvent.setup();
      render(
        <AppThemeProvider>
          <Switch slotProps={{ input: { "aria-label": "s" } }} />
          <Checkbox slotProps={{ input: { "aria-label": "c" } }} />
        </AppThemeProvider>,
      );
      for (const name of ["s", "c"]) {
        await user.tab();
        const input = screen.getByLabelText(name);
        expect(document.activeElement).toBe(input);
        expect(getComputedStyle(input.closest(".MuiButtonBase-root")!).outlineWidth).toBe("3px");
      }
    } finally {
      localStorage.removeItem("suspicious.theme");
    }
  });
});
