import { describe, it, expect, vi } from "vitest";
import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { SnackbarProvider } from "notistack";
import { renderWithProviders } from "@/test/utils";
import { CopyIconButton } from "../CopyIconButton";

describe("CopyIconButton", () => {
  it("says when the copy failed", async () => {
    const user = userEvent.setup();
    const write = vi.spyOn(navigator.clipboard, "writeText").mockRejectedValue(new Error("denied"));
    try {
      renderWithProviders(<SnackbarProvider><CopyIconButton text="abc" /></SnackbarProvider>);
      await user.click(screen.getByRole("button"));
      expect(await screen.findByText("Could not copy.")).toBeInTheDocument();
    } finally {
      write.mockRestore();
    }
  });
});
