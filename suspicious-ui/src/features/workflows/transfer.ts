import type { Definition } from "./model";

const FORMAT = "suspicious-workflow";
const MAX_FILE = 1_000_000; // characters; the server stores at most 200,000 bytes of definition

export type WorkflowFile = { name: string; definition: Definition };

export const toFile = (name: string, definition: Definition): string =>
  JSON.stringify({ format: FORMAT, version: 1, name, definition }, null, 2);

export const fileName = (name: string): string =>
  `${name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "workflow"}.workflow.json`;

/** The name and definition in a file. The definition is the server's to check. */
export function readFile(text: string): WorkflowFile {
  const bad = new Error("This is not a workflow file.");
  if (text.length > MAX_FILE) throw bad;
  let data: { format?: unknown; name?: unknown; definition?: unknown } | null;
  try {
    data = JSON.parse(text);
  } catch {
    throw bad;
  }
  if (data?.format !== FORMAT || typeof data.definition !== "object" || data.definition === null) throw bad;
  return { name: typeof data.name === "string" ? data.name : "", definition: data.definition as Definition };
}

export function download(name: string, definition: Definition): void {
  const url = URL.createObjectURL(new Blob([toFile(name, definition)], { type: "application/json" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = fileName(name);
  link.click();
  URL.revokeObjectURL(url);
}
