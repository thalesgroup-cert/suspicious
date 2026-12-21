import { describe, it, expect } from "vitest";
import { render, screen } from "@testing-library/react";

import ProblemsAlert from "../components/ProblemsAlert";

const problems = [{ block: "a", message: "Pick a check." }];

describe("ProblemsAlert", () => {
  it("says the draft is saved with its problems, and that it cannot be published", () => {
    render(<ProblemsAlert problems={problems} label={(b) => b} onSelect={() => {}} />);
    expect(screen.getByText(/saved as it is/)).toBeInTheDocument();
  });

  it("says instead that edits since the Check are not checked", () => {
    render(<ProblemsAlert problems={problems} stale label={(b) => b} onSelect={() => {}} />);
    expect(screen.getByText(/not checked yet/)).toBeInTheDocument();
    expect(screen.queryByText(/saved as it is/)).not.toBeInTheDocument();
  });
});
