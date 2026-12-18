import * as React from "react";
import { describe, expect, it, vi } from "vitest";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

// d3-drag (inside the library) reads event.view, which user-event does not set on mouse events: click with fireEvent.
import { renderWithProviders } from "@/test/utils";

import type { CheckInfo } from "../api";
import AddMenu from "../components/AddMenu";
import FlowCanvas from "../components/FlowCanvas";
import { placeBlock } from "../flow";
import type { Definition } from "../model";
import { addCheck, addDecision, removeBlock } from "../model";

const checks: CheckInfo[] = [
  { key: "base.lists", label: "Lists", layer: "base", outputs: { deny_listed: "bool" } },
  { key: "base.headers", label: "Headers", layer: "base", outputs: { spf_fail: "bool" } },
];
const def = (): Definition => ({
  blocks: {
    start: { type: "start" }, a: { type: "check", check: "base.lists" }, b: { type: "check", check: "base.headers" },
    end: { type: "end" },
  },
  links: [{ from: "start", way: "next", to: "a" }, { from: "a", way: "done", to: "b" }, { from: "b", way: "done", to: "end" }],
});

function Harness({ initial, readOnly = false, first = "a", spy }: {
  initial: Definition; readOnly?: boolean; first?: string; spy?: (d: Definition) => void;
}) {
  const [definition, setDefinition] = React.useState(initial);
  const [selected, setSelected] = React.useState(first);
  return (
    <>
      <FlowCanvas definition={definition} checks={checks} problems={[{ block: "b", message: "bad" }]} selected={selected}
        readOnly={readOnly} maxBlocks={60} onSelect={setSelected} onRefused={() => undefined}
        edit={(change) => setDefinition((d) => { const next = change(d); spy?.(next); return next; })} />
      <output data-testid="blocks">{Object.keys(definition.blocks).sort().join(",")}</output>
      <output data-testid="selected">{selected}</output>
    </>
  );
}
const blocks = () => screen.getByTestId("blocks").textContent;

describe("FlowCanvas", () => {
  it("names the region and shows each box by its label, with its problem count", async () => {
    renderWithProviders(<Harness initial={def()} />);
    expect(await screen.findByRole("region", { name: "Workflow graph" })).toBeInTheDocument();
    for (const label of ["Start", "Lists", "Headers", "End"]) expect(await screen.findByText(label)).toBeInTheDocument();
    expect(screen.getByText("1 problem")).toBeInTheDocument();
  });

  it("selects a box on click and marks it", async () => {
    const { container } = renderWithProviders(<Harness initial={def()} />);
    fireEvent.click(await screen.findByText("Headers"));
    await waitFor(() => expect(screen.getByTestId("selected").textContent).toBe("b"));
    expect(container.querySelector(".react-flow__node.selected")?.getAttribute("data-id")).toBe("b");
  });

  it("removes the selected check with Delete, as the list does", async () => {
    const spy = vi.fn();
    renderWithProviders(<Harness initial={def()} spy={spy} />);
    fireEvent.click(await screen.findByText("Lists"));
    await userEvent.keyboard("{Delete}");
    await waitFor(() => expect(blocks()).toBe("b,end,start"));
    expect(spy).toHaveBeenCalledTimes(1);
    expect(spy.mock.calls[0][0]).toEqual(removeBlock(def(), "a"));
  });

  it("does not remove Start or End", async () => {
    const spy = vi.fn();
    renderWithProviders(<Harness initial={def()} spy={spy} />);
    fireEvent.click(await screen.findByText("Start"));
    await userEvent.keyboard("{Delete}");
    fireEvent.click(screen.getByText("End"));
    await userEvent.keyboard("{Delete}");
    expect(spy).not.toHaveBeenCalled();
    expect(blocks()).toBe("a,b,end,start");
  });

  it("does not change a read only workflow, but still selects", async () => {
    const spy = vi.fn();
    renderWithProviders(<Harness initial={def()} readOnly spy={spy} />);
    fireEvent.click(await screen.findByText("Headers"));
    await userEvent.keyboard("{Delete}");
    expect(spy).not.toHaveBeenCalled();
    expect(screen.getByTestId("selected").textContent).toBe("b");
  });

  it("draws a draft with no start block and a draft with no blocks", async () => {
    const noStart: Definition = { blocks: { a: { type: "check", check: "base.lists" }, end: { type: "end" } }, links: [] };
    const first = renderWithProviders(<Harness initial={noStart} first="a" />);
    expect(await screen.findByText("Lists")).toBeInTheDocument();
    first.unmount();
    renderWithProviders(<Harness initial={{ blocks: {}, links: [] }} first="" />);
    expect(await screen.findByRole("region", { name: "Workflow graph" })).toBeInTheDocument();
  });
});

describe("adding a block where a connection was dropped", () => {
  it("lists the checks by layer and a decision", async () => {
    renderWithProviders(<AddMenu anchor={{ top: 50, left: 50 }} checks={checks} full={false} onPick={() => undefined} onClose={() => undefined} />);
    expect(await screen.findByRole("menuitem", { name: "Lists" })).toBeInTheDocument();
    expect(screen.getByRole("menuitem", { name: "Headers" })).toBeInTheDocument();
    expect(screen.getByRole("menuitem", { name: "Decision" })).toBeInTheDocument();
    expect(screen.getByText("base")).toBeInTheDocument();
  });

  it("picks a check or a decision, and does nothing when the workflow is full", async () => {
    const onPick = vi.fn();
    const view = renderWithProviders(<AddMenu anchor={{ top: 50, left: 50 }} checks={checks} full={false} onPick={onPick} onClose={() => undefined} />);
    await userEvent.click(await screen.findByRole("menuitem", { name: "Headers" }));
    expect(onPick).toHaveBeenCalledWith(checks[1]);
    await userEvent.click(screen.getByRole("menuitem", { name: "Decision" }));
    expect(onPick).toHaveBeenLastCalledWith("decision");
    view.unmount();
    renderWithProviders(<AddMenu anchor={{ top: 50, left: 50 }} checks={checks} full onPick={onPick} onClose={() => undefined} />);
    expect(await screen.findByRole("menuitem", { name: "Lists" })).toHaveAttribute("aria-disabled", "true");
  });

  it("placeBlock is addCheck or addDecision after the way", () => {
    const from = { id: "a", way: "failed" };
    expect(placeBlock(def(), from, checks[1], checks)).toEqual(addCheck(def(), "base.headers", "Headers", from));
    expect(placeBlock(def(), from, "decision", checks)).toEqual(addDecision(def(), from));
  });
});
