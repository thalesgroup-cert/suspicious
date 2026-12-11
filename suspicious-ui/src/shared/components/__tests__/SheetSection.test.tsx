import { describe, it, expect } from "vitest";
import { screen } from "@testing-library/react";
import { renderWithProviders } from "@/test/utils";
import { Section } from "../SheetSection";

describe("Section", () => {
  it("is a bordered card by default, so Overview sections separate", () => {
    renderWithProviders(<Section title="Why this verdict">body</Section>);
    const region = screen.getByText("body").closest("section") as HTMLElement;
    expect(getComputedStyle(region).borderTopWidth).toBe("1px");
    expect(getComputedStyle(region).borderTopLeftRadius).not.toBe("0px");
    expect(screen.getByText("Why this verdict")).toBeInTheDocument();
  });

  it("can be plain, for content that brings its own cards", () => {
    renderWithProviders(<Section title="Watcher findings" plain>body</Section>);
    const region = screen.getByText("body").closest("section") as HTMLElement;
    expect(getComputedStyle(region).borderTopWidth).toBe("0px");
  });
});
