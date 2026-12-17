import type { CheckInfo } from "./api";
import type { Block } from "./model";

/** What a step is called in the lists: its own label, else the check's, else its id. */
export function stepLabel(id: string, block: Block | undefined, checks: CheckInfo[]): string {
  if (!block) return id;
  if (block.type === "start") return "Start";
  if (block.type === "end") return "End";
  if (block.type === "decision") return block.label || "Decision";
  return block.label || checks.find((c) => c.key === block.check)?.label || id;
}
