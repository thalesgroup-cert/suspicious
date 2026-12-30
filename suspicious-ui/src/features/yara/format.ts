export function refusal(error: unknown): string {
  const data = (error as { response?: { data?: Record<string, unknown> } })?.response?.data;
  if (typeof data?.detail === "string") return data.detail;
  // a field the server refused: {"name": ["..."]}
  const field = Object.entries(data ?? {}).find(([, v]) => Array.isArray(v));
  return field ? `${field[0]}: ${(field[1] as string[]).join(" ")}` : "The request failed.";
}

export const when = (at: string) => `${at.slice(0, 16).replace("T", " ")} UTC`;
