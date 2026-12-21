import * as React from "react";
import { describe, expect, it, vi } from "vitest";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

// d3-drag (inside the library) reads event.view, which user-event does not set on mouse events: click with fireEvent.
import { page } from "@vitest/browser/context";
import { renderWithProviders } from "@/test/utils";

import type { CheckInfo } from "../api";
import AddMenu from "../components/AddMenu";
import FlowCanvas from "../components/FlowCanvas";
import { placeBlock } from "../flow";
import type { Definition } from "../model";
import { addCheck, addDecision, removeBlock } from "../model";

const checks: CheckInfo[] = [
  { key: "base.lists", label: "Lists", layer: "base", outputs: { deny_listed: "bool" }, description: "Is the sender on one of your lists?" },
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
      <button>outside</button>
      <output data-testid="blocks">{Object.keys(definition.blocks).sort().join(",")}</output>
      <output data-testid="selected">{selected}</output>
    </>
  );
}
const blocks = () => screen.getByTestId("blocks").textContent;
const arrow = async (id: string) =>
  waitFor(() => {
    const el = document.querySelector(`.react-flow__edge[data-id="${id}"]`);
    if (!el) throw new Error(`no arrow ${id}`);
    return el;
  });

describe("FlowCanvas", () => {
  it("fits a workflow into the canvas when it stays readable: every box is inside it", async () => {
    await page.viewport(1400, 900);
    let long = def();
    let at = { id: "b", way: "done" };
    for (let n = 0; n < 3; n++) {
      const next = addCheck(long, "base.lists", "Lists", at);
      long = next.def;
      at = { id: next.id, way: "done" };
    }
    renderWithProviders(<Harness initial={long} />);
    const region = await screen.findByRole("region", { name: "Workflow graph" });
    await waitFor(() => {
      const view = region.getBoundingClientRect();
      const boxes = [...region.querySelectorAll(".react-flow__node")].map((n) => n.getBoundingClientRect());
      expect(boxes.length).toBe(Object.keys(long.blocks).length);
      for (const b of boxes) {
        expect(b.left).toBeGreaterThanOrEqual(view.left - 2);
        expect(b.right).toBeLessThanOrEqual(view.right + 2);
        expect(b.top).toBeGreaterThanOrEqual(view.top - 2);
        expect(b.bottom).toBeLessThanOrEqual(view.bottom + 2);
      }
    });
    await page.viewport(414, 896);
  });

  const scaleOf = (region: HTMLElement) =>
    Number(/scale\(([\d.]+)\)/.exec(region.querySelector<HTMLElement>(".react-flow__viewport")?.style.transform ?? "")?.[1] ?? 0);

  it("never starts below a readable zoom: a long workflow opens at its Start instead", async () => {
    await page.viewport(1400, 900);
    let long = def();
    let at = { id: "b", way: "done" };
    for (let n = 0; n < 12; n++) {
      const next = addCheck(long, "base.lists", "Lists", at);
      long = next.def;
      at = { id: next.id, way: "done" };
    }
    renderWithProviders(<Harness initial={long} />);
    const region = await screen.findByRole("region", { name: "Workflow graph" });
    await waitFor(() => {
      expect(scaleOf(region)).toBeGreaterThanOrEqual(0.6);
      const start = [...region.querySelectorAll(".react-flow__node")].find((n) => n.getAttribute("data-id") === "start")!;
      const view = region.getBoundingClientRect();
      expect(start.getBoundingClientRect().left).toBeGreaterThanOrEqual(view.left - 2);
    });
    await page.viewport(414, 896);
  });

  it("shows what each box is: an icon for its kind and what a check looks at", async () => {
    renderWithProviders(<Harness initial={def()} />);
    const region = await screen.findByRole("region", { name: "Workflow graph" });
    expect(await screen.findByText("Is the sender on one of your lists?")).toBeInTheDocument();
    expect(region.querySelectorAll('[data-testid="FactCheckOutlinedIcon"]').length).toBe(2);
    expect(region.querySelector('[data-testid="PlayArrowOutlinedIcon"]')).not.toBeNull();
  });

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

describe("deleting arrows and the keyboard", () => {
  it("cuts only the selected arrow, not the selected box as well", async () => {
    const spy = vi.fn();
    renderWithProviders(<Harness initial={def()} spy={spy} first="a" />);
    fireEvent.click(await arrow("a:done"));
    await userEvent.keyboard("{Delete}");
    await waitFor(() => expect(spy).toHaveBeenCalledTimes(1));
    expect(blocks()).toBe("a,b,end,start");
    expect(spy.mock.calls[0][0].links.some((l: { from: string; way: string }) => l.from === "a" && l.way === "done")).toBe(false);
  });

  it("selects an arrow after another one was selected, whatever the order of the arrows", async () => {
    const spy = vi.fn();
    renderWithProviders(<Harness initial={def()} spy={spy} first="a" />);
    fireEvent.click(await arrow("b:done"));
    fireEvent.click(await arrow("a:done"));
    await userEvent.keyboard("{Delete}");
    await waitFor(() => expect(spy).toHaveBeenCalledTimes(1));
    expect(spy.mock.calls[0][0].links.some((l: { from: string; way: string }) => l.from === "a" && l.way === "done")).toBe(false);
    expect(spy.mock.calls[0][0].links.some((l: { from: string; way: string }) => l.from === "b" && l.way === "done")).toBe(true);
  });

  it("ignores Delete when the focus is on a control outside the canvas", async () => {
    const spy = vi.fn();
    renderWithProviders(<Harness initial={def()} spy={spy} first="a" />);
    fireEvent.click(await screen.findByText("Lists"));
    screen.getByRole("button", { name: "outside" }).focus();
    await userEvent.keyboard("{Delete}");
    expect(spy).not.toHaveBeenCalled();
    expect(blocks()).toBe("a,b,end,start");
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

describe("FlowCanvas, finding your way", () => {
  const drawn = (id: string) => document.querySelector(`.react-flow__edge[data-id="${id}"]`);

  it("draws an unlinked failed way only for the selected step", async () => {
    renderWithProviders(<Harness initial={def()} first="a" />);
    await arrow("a:failed:end");
    expect(drawn("b:failed:end")).toBeNull();
  });

  it("finds a step by name and selects it", async () => {
    renderWithProviders(<Harness initial={def()} />);
    await userEvent.type(screen.getByRole("combobox", { name: "Find a step" }), "Head");
    await userEvent.click(screen.getByRole("option", { name: "Headers" }));
    expect(screen.getByTestId("selected").textContent).toBe("b");
  });

  it("keeps the search box off the canvas, where it would cover a step", async () => {
    renderWithProviders(<Harness initial={def()} />);
    await arrow("a:done");
    expect(screen.getByRole("region", { name: "Workflow graph" }).contains(screen.getByRole("combobox", { name: "Find a step" }))).toBe(false);
  });

  it("shows a minimap", async () => {
    renderWithProviders(<Harness initial={def()} />);
    await arrow("a:done");
    expect(document.querySelector(".react-flow__minimap")).not.toBeNull();
  });
});

describe("FlowCanvas, adding on a line", () => {
  const plus = (name: string) => screen.queryByRole("button", { name });

  it("has a + on a line, and adds the picked step there", async () => {
    let now = def();
    renderWithProviders(<Harness initial={def()} spy={(d) => { now = d; }} />);
    await arrow("a:done");
    fireEvent.click(await screen.findByRole("button", { name: "Add a step between Lists and Headers" }));
    fireEvent.click(screen.getByRole("menuitem", { name: "Lists" }));
    const added = now.links.find((l) => l.from === "a" && l.way === "done")!.to;
    expect(added).not.toBe("b");
    expect(now.links.find((l) => l.from === added && l.way === "failed")?.to).toBe("b");
  });

  it("has no + on a read-only workflow", async () => {
    renderWithProviders(<Harness initial={def()} readOnly />);
    await arrow("a:done");
    expect(plus("Add a step between Lists and Headers")).toBeNull();
  });
});

describe("AddMenu search", () => {
  it("narrows the list by what is typed, and Enter takes the first match", async () => {
    const onPick = vi.fn();
    renderWithProviders(<AddMenu anchor={{ top: 50, left: 50 }} checks={checks} full={false} onPick={onPick} onClose={() => undefined} />);
    await userEvent.type(screen.getByRole("textbox", { name: "Search steps" }), "head");
    expect(screen.queryByRole("menuitem", { name: "Lists" })).toBeNull();
    expect(screen.queryByRole("menuitem", { name: "Decision" })).toBeNull();
    await userEvent.keyboard("{Enter}");
    expect(onPick).toHaveBeenCalledWith(checks[1]);
  });

  it("keeps the canvas to the bottom of the window when something appears above it", async () => {
    await page.viewport(1400, 900);
    function Above() {
      const [pad, setPad] = React.useState(0);
      return (
        <>
          <div style={{ height: 100 + pad }} />
          <button onClick={() => setPad(80)}>grow</button>
          <Harness initial={def()} />
        </>
      );
    }
    renderWithProviders(<Above />);
    const region = await screen.findByRole("region", { name: "Workflow graph" });
    await userEvent.click(screen.getByRole("button", { name: "grow" }));
    await waitFor(() => expect(region.getBoundingClientRect().bottom).toBeLessThanOrEqual(window.innerHeight));
    await page.viewport(414, 896);
  });
});
