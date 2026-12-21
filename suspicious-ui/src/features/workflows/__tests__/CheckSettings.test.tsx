import * as React from "react";
import { describe, it, expect } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import type { BlocksCatalog } from "../api";
import CheckSettings from "../components/CheckSettings";
import type { Definition } from "../model";

const catalog: BlocksCatalog = {
  checks: [
    { key: "base.lists", label: "Lists", layer: "base", outputs: {}, description: "Is the sender on one of your lists?" },
    { key: "base.regex", label: "Text pattern", layer: "base", outputs: { matched: "bool" } },
  ],
  operators: [], overs: [], joins: [], check_ways: ["done", "no_data", "failed"], max_blocks: 60,
  regex: { key: "base.regex", fields: ["subject", "sender", "body", "headers", "links"], max_pattern: 200 },
};

function Harness({ check }: { check: string }) {
  const [def, setDef] = React.useState<Definition>({
    blocks: { start: { type: "start" }, a: { type: "check", check }, end: { type: "end" } },
    links: [{ from: "start", way: "next", to: "a" }, { from: "a", way: "done", to: "end" }],
  });
  return (
    <>
      <CheckSettings definition={def} id="a" catalog={catalog} readOnly={false}
        edit={(change) => setDef((d) => change(d))} select={() => {}} />
      <output data-testid="def">{JSON.stringify(def.blocks.a)}</output>
    </>
  );
}
const state = () => JSON.parse(screen.getByTestId("def").textContent ?? "{}");

describe("CheckSettings, text pattern", () => {
  it("sets the part of the mail and the pattern", async () => {
    render(<Harness check="base.regex" />);
    await userEvent.selectOptions(screen.getByLabelText("Search in"), "subject");
    await userEvent.type(screen.getByLabelText("Pattern"), "invoice \\d+");
    expect(state()).toMatchObject({ field: "subject", pattern: "invoice \\d+" });
    expect(screen.getByLabelText("Pattern")).toHaveAttribute("maxlength", "200");
  });

  it("shows no pattern settings on another check", () => {
    render(<Harness check="base.lists" />);
    expect(screen.queryByLabelText("Pattern")).toBeNull();
    expect(screen.queryByLabelText("Search in")).toBeNull();
  });
});

describe("CheckSettings, label", () => {
  it("says what an empty label defaults to, and stops once one is typed", async () => {
    render(<Harness check="base.lists" />);
    expect(screen.getByText("Defaults to Lists")).toBeInTheDocument();
    await userEvent.type(screen.getByLabelText("Label"), "Mine");
    expect(screen.queryByText("Defaults to Lists")).not.toBeInTheDocument();
  });

  it("shows what the chosen check does", () => {
    render(<Harness check="base.lists" />);
    expect(screen.getByText("Is the sender on one of your lists?")).toBeInTheDocument();
  });
});

function RoutesHarness({ links }: { links: Definition["links"] }) {
  const [def, setDef] = React.useState<Definition>({
    blocks: {
      start: { type: "start" }, a: { type: "check", check: "base.lists" }, b: { type: "check", check: "base.lists", label: "Second" }, end: { type: "end" },
    },
    links,
  });
  return (
    <>
      <CheckSettings definition={def} id="a" catalog={catalog} readOnly={false}
        edit={(change) => setDef((d) => change(d))} select={() => {}} />
      <output data-testid="links">{JSON.stringify(def.links.filter((l) => l.from === "a").map((l) => `${l.way}>${l.to}`))}</output>
    </>
  );
}
const SAME: Definition["links"] = [
  { from: "start", way: "next", to: "a" }, { from: "a", way: "done", to: "b" },
  { from: "a", way: "no_data", to: "b" }, { from: "a", way: "failed", to: "b" }, { from: "b", way: "done", to: "end" },
];

describe("CheckSettings, routes", () => {
  it("says so once when every route goes to the same step", () => {
    render(<RoutesHarness links={SAME} />);
    expect(screen.getByText("All routes: Second")).toBeInTheDocument();
    expect(screen.queryByLabelText("When no_data, go to")).not.toBeInTheDocument();
  });

  it("sets all routes together, and can set them apart", async () => {
    render(<RoutesHarness links={SAME} />);
    await userEvent.selectOptions(screen.getByLabelText("Send all routes to"), "");
    expect(JSON.parse(screen.getByTestId("links").textContent ?? "[]")).toEqual([]);
    expect(screen.getByText("All routes: End")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Set routes apart" }));
    for (const way of ["done", "no_data", "failed"]) expect(screen.getByLabelText(`When ${way}, go to`)).toBeInTheDocument();
  });

  it("shows each route when they differ", () => {
    render(<RoutesHarness links={SAME.filter((l) => l.way !== "failed")} />);
    expect(screen.queryByText(/^All routes:/)).not.toBeInTheDocument();
    expect(screen.getByLabelText("When failed, go to")).toBeInTheDocument();
  });
});
