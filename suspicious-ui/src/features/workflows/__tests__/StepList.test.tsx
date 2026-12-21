import { describe, it, expect } from "vitest";
import { render, screen, within } from "@testing-library/react";

import type { CheckInfo } from "../api";
import StepList from "../components/StepList";
import type { Definition } from "../model";

const checks: CheckInfo[] = [
  { key: "base.lists", label: "Lists", layer: "base", outputs: {}, description: "Is the sender on one of your lists?" },
];
const definition: Definition = {
  blocks: {
    start: { type: "start" },
    a: { type: "check", check: "base.lists" },
    d: { type: "decision", branches: [{ way: "yes", join: "all", conditions: [] }] },
    end: { type: "end" },
  },
  links: [{ from: "start", way: "next", to: "a" }, { from: "a", way: "done", to: "d" }, { from: "d", way: "yes", to: "end" }],
};

describe("StepList", () => {
  it("describes a check in words, not by its id", () => {
    render(<StepList definition={definition} checks={checks} selected="" problems={[]} onSelect={() => {}} />);
    const row = screen.getByRole("button", { name: /^Lists/ });
    expect(within(row).getByText("Is the sender on one of your lists?")).toBeInTheDocument();
    expect(screen.queryByText(/base\\.lists/)).not.toBeInTheDocument();
  });

  it("gives a decision its own icon", () => {
    render(<StepList definition={definition} checks={checks} selected="" problems={[]} onSelect={() => {}} />);
    expect(within(screen.getByRole("button", { name: /^Decision/ })).getByTestId("AltRouteIcon")).toBeInTheDocument();
    expect(within(screen.getByRole("button", { name: /^Lists/ })).queryByTestId("AltRouteIcon")).not.toBeInTheDocument();
  });
});
