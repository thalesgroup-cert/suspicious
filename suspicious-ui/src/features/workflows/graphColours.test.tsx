import { describe, expect, it } from "vitest";
import { render } from "@testing-library/react";
import { ThemeProvider } from "@mui/material";
import { themes } from "@/styles/themes";
import { contrastRatio, flatten } from "@/shared/lib/contrast";
import { graphColours } from "./graphColours";
import FlowCanvas from "./components/FlowCanvas";

describe("graph colours", () => {
  it("keep lines and minimap boxes visible in every theme", () => {
    const wrong = Object.entries(themes).flatMap(([name, theme]) => {
      const c = graphColours(theme);
      return [["line", contrastRatio(c.line, c.canvas)], ["box", contrastRatio(c.box, c.map)]]
        .filter(([, ratio]) => (ratio as number) < 3)
        .map(([part, ratio]) => `${name} ${part} ${(ratio as number).toFixed(1)}`);
    });
    expect(wrong).toEqual([]);
  });

  it("are what the canvas draws with", () => {
    const theme = themes.midnight;
    const { container } = render(
      <ThemeProvider theme={theme}>
        <FlowCanvas
          definition={{ blocks: { start: { type: "start" }, end: { type: "end" } }, links: [{ from: "start", way: "next", to: "end" }] }}
          checks={[]} problems={[]} selected="" readOnly maxBlocks={60} edit={() => {}} onSelect={() => {}} onRefused={() => {}} />
      </ThemeProvider>,
    );
    const flow = container.querySelector(".react-flow")!;
    expect(flatten(getComputedStyle(flow).backgroundColor, "#000000")).toBe(flatten(theme.palette.background.default, "#000000"));
    expect(getComputedStyle(flow).getPropertyValue("--xy-edge-stroke").trim()).toBe(graphColours(theme).line);
  });
});
