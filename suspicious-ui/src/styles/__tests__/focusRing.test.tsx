import { describe, it, expect } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Box, Button, Chip, MenuItem, MenuList, Tab, Tabs } from "@mui/material";
import { AppThemeProvider } from "@/styles/ThemeStore";

describe("keyboard focus", () => {
  it("draws a ring on a focused button, chip and focusable row", async () => {
    const user = userEvent.setup();
    render(
      <AppThemeProvider>
        <Button>Open</Button>
        <Chip label="42" onClick={() => {}} />
        <div tabIndex={0}>row</div>
      </AppThemeProvider>,
    );
    for (const el of [screen.getByRole("button", { name: "Open" }), screen.getByRole("button", { name: "42" }), screen.getByText("row")]) {
      await user.tab();
      expect(document.activeElement).toBe(el);
      expect(getComputedStyle(el).outlineStyle).toBe("solid");
      expect(getComputedStyle(el).outlineWidth).toBe("2px");
    }
  });

  it("leaves a ring that a component draws itself", async () => {
    const user = userEvent.setup();
    render(
      <AppThemeProvider>
        <Box tabIndex={0} sx={{ "&:focus-visible": { outline: "4px dashed red", outlineOffset: 2 } }}>own</Box>
      </AppThemeProvider>,
    );
    await user.tab();
    expect(getComputedStyle(screen.getByText("own")).outlineStyle).toBe("dashed");
  });

  it("draws the ring inside tabs and menu items, whose containers clip it", async () => {
    const user = userEvent.setup();
    render(
      <AppThemeProvider>
        <Tabs value={0}><Tab label="One" /></Tabs>
        <MenuList><MenuItem tabIndex={0}>Two</MenuItem></MenuList>
      </AppThemeProvider>,
    );
    for (const el of [screen.getByRole("tab", { name: "One" }), screen.getByRole("menuitem", { name: "Two" })]) {
      await user.tab();
      expect(document.activeElement).toBe(el);
      expect(getComputedStyle(el).outlineOffset).toBe("-2px");
    }
  });
});
