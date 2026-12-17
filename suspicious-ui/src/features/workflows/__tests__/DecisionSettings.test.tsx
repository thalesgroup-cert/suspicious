import * as React from "react";
import { describe, it, expect } from "vitest";
import { fireEvent, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import type { CheckInfo } from "../api";
import DecisionSettings from "../components/DecisionSettings";
import type { Definition } from "../model";
import { earlierOutputs } from "../model";

const checks: CheckInfo[] = [
  { key: "base.lists", label: "Lists", layer: "base", outputs: { deny_listed: "bool", hits: "int", note: "str" } },
];
const operators = ["is", "is_not", "at_least", "at_most", "contains"];
const overs = ["any", "all", "count"];
const joins = ["all", "any"];

const start = (): Definition => ({
  blocks: {
    start: { type: "start" },
    a: { type: "check", check: "base.lists" },
    d: { type: "decision", branches: [{ way: "yes", join: "all", conditions: [] }] },
    end: { type: "end" },
  },
  links: [
    { from: "start", way: "next", to: "a" }, { from: "a", way: "done", to: "d" }, { from: "d", way: "yes", to: "end" },
  ],
});

function Harness({ initial }: { initial: Definition }) {
  const [def, setDef] = React.useState(initial);
  return (
    <>
      <DecisionSettings definition={def} id="d" checks={checks} operators={operators} overs={overs} joins={joins}
        readOnly={false} edit={(change) => setDef((d) => change(d))} />
      <output data-testid="def">{JSON.stringify(def.blocks.d)}</output>
    </>
  );
}
const state = () => JSON.parse(screen.getByTestId("def").textContent ?? "{}");
const optionNames = (select: HTMLElement) => within(select).getAllByRole("option").map((o) => o.textContent);

describe("DecisionSettings", () => {
  it("builds a condition on a boolean output with a switch", async () => {
    render(<Harness initial={start()} />);
    await userEvent.click(screen.getByRole("button", { name: "Add condition" }));
    await userEvent.selectOptions(screen.getByLabelText("Reads"), "a.deny_listed");
    await userEvent.selectOptions(screen.getByLabelText("Operator"), "is");
    await userEvent.click(screen.getByRole("switch", { name: "Value" }));
    expect(state().branches[0].conditions[0]).toMatchObject({ block: "a", output: "deny_listed", op: "is", value: true });
  });

  it("offers at_least for a number output and keeps the value a number", async () => {
    render(<Harness initial={start()} />);
    await userEvent.click(screen.getByRole("button", { name: "Add condition" }));
    await userEvent.selectOptions(screen.getByLabelText("Reads"), "a.hits");
    expect(optionNames(screen.getByLabelText("Operator"))).toContain("at_least");
    await userEvent.selectOptions(screen.getByLabelText("Operator"), "at_least");
    await userEvent.clear(screen.getByLabelText("Value"));
    await userEvent.type(screen.getByLabelText("Value"), "3");
    expect(state().branches[0].conditions[0]).toMatchObject({ output: "hits", op: "at_least", value: 3 });
  });

  it("offers contains for a text output only", async () => {
    render(<Harness initial={start()} />);
    await userEvent.click(screen.getByRole("button", { name: "Add condition" }));
    await userEvent.selectOptions(screen.getByLabelText("Reads"), "a.note");
    expect(optionNames(screen.getByLabelText("Operator"))).toContain("contains");
    await userEvent.selectOptions(screen.getByLabelText("Reads"), "a.deny_listed");
    expect(optionNames(screen.getByLabelText("Operator"))).not.toContain("contains");
  });

  it("shows a condition on a removed block as missing without throwing", () => {
    const def = start();
    (def.blocks.d as { branches: { conditions: unknown[] }[] }).branches[0].conditions = [
      { block: "gone", output: "x", op: "is", value: true },
    ];
    render(<Harness initial={def} />);
    expect(within(screen.getByLabelText("Reads")).getByRole("option", { name: "gone.x (missing)" })).toBeInTheDocument();
  });

  it("offers exactly the outputs of the earlier checks", async () => {
    const def = start();
    render(<Harness initial={def} />);
    await userEvent.click(screen.getByRole("button", { name: "Add condition" }));
    const wanted = earlierOutputs(def, "d", { "base.lists": checks[0].outputs }).map((o) => `${o.label} ${o.output}`);
    expect(optionNames(screen.getByLabelText("Reads")).filter((n) => n && !/Choose/.test(n))).toEqual(wanted);
  });

  it("adds, renames and removes a branch", async () => {
    render(<Harness initial={start()} />);
    await userEvent.click(screen.getByRole("button", { name: "Add branch" }));
    expect(state().branches.map((b: { way: string }) => b.way)).toEqual(["yes", "branch 2"]);
    await userEvent.click(screen.getAllByRole("button", { name: "Remove branch" })[1]);
    expect(state().branches).toHaveLength(1);
  });

  it("counts: over count on a boolean output takes a number and the number operators", async () => {
    render(<Harness initial={start()} />);
    await userEvent.click(screen.getByRole("button", { name: "Add condition" }));
    await userEvent.selectOptions(screen.getByLabelText("Over several results"), "count");
    expect(optionNames(screen.getByLabelText("Operator"))).toContain("at_least");
    await userEvent.clear(screen.getByLabelText("Value"));
    await userEvent.type(screen.getByLabelText("Value"), "2");
    expect(state().branches[0].conditions[0]).toMatchObject({ over: "count", op: "at_least", value: 2 });
  });

  it("renaming a branch keystroke by keystroke through another branch's name keeps both ways", async () => {
    const def = start();
    (def.blocks.d as { branches: unknown[] }).branches.push({ way: "x", join: "all", conditions: [] });
    def.links.push({ from: "d", way: "x", to: "a" });
    render(<Harness initial={def} />);
    const name = screen.getAllByLabelText("Branch name")[1];
    await userEvent.clear(name);
    await userEvent.type(name, "yes_strong");
    await userEvent.tab();
    expect(state().branches.map((b: { way: string }) => b.way)).toEqual(["yes", "yes_strong"]);
  });

  it("shows why a branch name is refused and keeps the old one", async () => {
    const def = start();
    (def.blocks.d as { branches: unknown[] }).branches.push({ way: "x", join: "all", conditions: [] });
    render(<Harness initial={def} />);
    const name = screen.getAllByLabelText("Branch name")[1];
    await userEvent.clear(name);
    await userEvent.type(name, "yes");
    await userEvent.tab();
    expect(screen.getByText("Another branch already has this name")).toBeInTheDocument();
    expect(state().branches.map((b: { way: string }) => b.way)).toEqual(["yes", "x"]);
  });

  it("keeps a whole number whole", async () => {
    render(<Harness initial={start()} />);
    await userEvent.click(screen.getByRole("button", { name: "Add condition" }));
    await userEvent.selectOptions(screen.getByLabelText("Reads"), "a.hits");
    fireEvent.change(screen.getByLabelText("Value"), { target: { value: "2.7" } });
    expect(state().branches[0].conditions[0].value).toBe(2);
  });

  it("shows a switch for a true or false value even when its output is gone", () => {
    const def = start();
    (def.blocks.d as { branches: { conditions: unknown[] }[] }).branches[0].conditions = [
      { block: "gone", output: "x", op: "is", value: true },
    ];
    render(<Harness initial={def} />);
    expect(screen.getByRole("switch", { name: "Value" })).toBeChecked();
  });
});
