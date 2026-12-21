import { describe, it, expect } from "vitest";
import { renderWithProviders } from "@/test/utils";
import { SeverityCard, type Severity } from "@/features/about/components/content";
import { PRESET_DEFAULT } from "@/styles/colorStore";

// Raw text of every non-test source file: one rule for the words and formats the screens share.
const sources = import.meta.glob(["/src/**/*.{ts,tsx}", "!/src/**/*.test.*", "!/src/**/__tests__/**", "!/src/test/**", "!/src/bones/**"], {
  query: "?raw", import: "default", eager: true,
}) as Record<string, string>;

// Comments are for developers; the rules below are about what a reader sees.
const code = (text: string) => text.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");

const offenders = (re: RegExp) =>
  Object.entries(sources)
    .filter(([, text]) => re.test(code(text)))
    .map(([path]) => path);

describe("one word for one thing", () => {
  it("uses American spelling for the words that were mixed", () => {
    // `analysed_at` is the backend's field name and stays.
    expect(offenders(/\b(?:[Aa]nalysed(?!_at)|[Aa]uthorised|recognis\w*|[Oo]rganis\w*|coloured|Colours? (?:by|cover)|finalised|labelled (?:mails?|members?))\b/)).toEqual([]);
  });

  it("calls the case thread Comments in both drawers", () => {
    expect(offenders(/\bDiscussion\b/)).toEqual([]);
  });
});

describe("one format for one thing", () => {
  it("writes dates through fmtDate and fmtDateTime only", () => {
    expect(offenders(/new Date\([^)]*\)\.toLocale(?:Date)?String\(\)/).filter((p) => !p.endsWith("/shared/lib/scoreUtils.ts"))).toEqual([]);
  });
});

describe("one colour for one verdict", () => {
  const rgb = (hex: string) => {
    const n = parseInt(hex.slice(1), 16);
    return `rgb(${n >> 16}, ${(n >> 8) & 255}, ${n & 255})`;
  };

  it.each(["safe", "inconclusive", "suspicious", "dangerous"] as Severity[])("the About %s card uses the colour the chips use", (severity) => {
    const { container } = renderWithProviders(<SeverityCard severity={severity} title="t" subtitle="s" bullets={[]} />);
    const gradients = [...container.querySelectorAll("*")].map((el) => getComputedStyle(el).backgroundImage).filter((v) => v.includes("linear-gradient"));
    expect(gradients.some((g) => g.includes(rgb(PRESET_DEFAULT.result[severity].main)))).toBe(true);
  });
});
