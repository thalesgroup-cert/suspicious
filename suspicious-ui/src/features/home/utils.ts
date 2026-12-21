export function short(text: string | undefined, max = 64) {
  const t = (text ?? "").trim();
  if (!t) return "";
  return t.length > max ? `${t.slice(0, max - 1)}…` : t;
}

export function sum(values: number[]) {
  return values.reduce((a, b) => a + b, 0);
}

export const DANGER_ORDER = ["Safe", "Inconclusive", "Suspicious", "Dangerous"] as const;
export type DangerLabel = (typeof DANGER_ORDER)[number];
