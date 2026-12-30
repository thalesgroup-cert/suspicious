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

  it("are the same size as the buttons beside them", () => {
    const wrong = Object.entries(themes).flatMap(([name, theme]) => {
      const { unmount } = render(
        <ThemeProvider theme={theme}>
          {(["text", "outlined", "contained"] as const).flatMap((variant) => [
            // Some themes give only the primary filled button a border of its own, so compare with another.
            <Button key={variant} variant={variant} color="success">same {variant}</Button>,
            <Button key={`${variant} error`} variant={variant} color="error">bad  {variant}</Button>,
          ])}
        </ThemeProvider>,
      );
      const bad = ["text", "outlined", "contained"].filter((v) => {
        const height = (start: string) => screen.getByRole("button", { name: new RegExp(`^${start} +${v}$`) }).offsetHeight;
        return height("same") !== height("bad");
      }).map((v) => `${name} ${v}`);
      unmount();
      return bad;
    });
    expect(wrong).toEqual([]);
  });

  it("keep what a theme does on hover besides colour", () => {
    const style = themes.high_contrast.components?.MuiButton?.styleOverrides?.text as (p: unknown) => Record<string, unknown>;
    const own = style({ ownerState: {} })["&:hover"] as Record<string, unknown>;
    expect(own.textDecoration).toBeDefined();
    const forError = style({ ownerState: { color: "error" } })["&:hover"] as Record<string, unknown>;
    expect(forError.textDecoration).toBe(own.textDecoration);
  });
});
