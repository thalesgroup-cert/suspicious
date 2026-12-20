import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { ThemeProvider } from "@mui/material";
import { themes } from "@/styles/themes";
import { contrastRatio, flatten } from "@/shared/lib/contrast";
import { ResultChip } from "../SemanticChips";

vi.mock("@/styles/colorStore", async (orig) => ({
  ...(await orig<typeof import("@/styles/colorStore")>()),
  useResultColors: () => ({ safe: { main: "#FFE066" } }),
}));

describe("colour preview chips", () => {
  it("keep a pale colour readable on their own fill", () => {
    const theme = themes.light;
    render(
      <ThemeProvider theme={theme}>
        <ResultChip value="safe" />
      </ThemeProvider>,
    );
    const chip = screen.getByText("Safe").parentElement!;
    const fill = flatten(getComputedStyle(chip).backgroundColor, theme.palette.background.paper);
    expect(contrastRatio(flatten(getComputedStyle(chip).color, fill), fill)).toBeGreaterThanOrEqual(4.5);
  });
});
