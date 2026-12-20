import { describe, it, expect } from "vitest";
import { render, screen } from "@testing-library/react";
import { Button, ThemeProvider } from "@mui/material";
import { decomposeColor } from "@mui/material/styles";
import { themes } from "@/styles/themes";

const rgb = (c: string) => decomposeColor(c).values.slice(0, 3);

describe("error buttons", () => {
  it("keep the error colour in every theme, as text, outlined and contained buttons", () => {
    const wrong = Object.entries(themes).flatMap(([name, theme]) => {
      const { unmount } = render(
        <ThemeProvider theme={theme}>
          <Button color="error">text</Button>
          <Button color="error" variant="outlined">outlined</Button>
          <Button color="error" variant="contained">contained</Button>
        </ThemeProvider>,
      );
      const bad = ["text", "outlined"]
        .filter((v) => String(rgb(getComputedStyle(screen.getByRole("button", { name: v })).color)) !== String(rgb(theme.palette.error.main)))
        .map((v) => `${name} ${v}`);
      // Contained: the label is the one meant to sit on the error colour.
      const filled = getComputedStyle(screen.getByRole("button", { name: "contained" })).color;
      if (String(rgb(filled)) !== String(rgb(theme.palette.error.contrastText))) bad.push(`${name} contained`);
      unmount();
      return bad;
    });
    expect(wrong).toEqual([]);
  });
});
