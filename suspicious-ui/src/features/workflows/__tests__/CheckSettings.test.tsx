import * as React from "react";
import { describe, it, expect } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import type { BlocksCatalog } from "../api";
import CheckSettings from "../components/CheckSettings";
import type { Definition } from "../model";

const catalog: BlocksCatalog = {
  checks: [
    { key: "base.lists", label: "Lists", layer: "base", outputs: {} },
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
