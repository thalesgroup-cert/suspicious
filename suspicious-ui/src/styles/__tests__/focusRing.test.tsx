import { describe, it, expect } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Button, Chip } from "@mui/material";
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
});
