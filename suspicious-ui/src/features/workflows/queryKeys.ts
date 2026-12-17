/** Root key "workflows": one invalidation after a write refreshes the list, the open workflow and its versions. */
export const workflowKeys = {
  all: ["workflows"] as const,
  blocks: () => ["workflows", "blocks"] as const,
  one: (id: number) => ["workflows", id] as const,
  version: (id: number, number: number) => ["workflows", id, "version", number] as const,
};
