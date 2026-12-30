import { describe, expect, it } from "vitest";
import { screen } from "@testing-library/react";
import { renderWithProviders } from "@/test/utils";
import { DashboardCard } from "../DashboardCard";

describe("DashboardCard", () => {
  it("titles the card with a heading", () => {
    renderWithProviders(<DashboardCard title="Recent activity">body</DashboardCard>);
    expect(screen.getByRole("heading", { name: "Recent activity", level: 2 })).toBeInTheDocument();
  });
});
