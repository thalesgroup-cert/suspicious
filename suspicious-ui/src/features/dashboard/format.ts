import type { ScopeOption } from "@/features/dashboard/api";
import { ensureContrast } from "@/shared/lib/contrast";

export function monthName(m: number) {
  return new Date(2000, m - 1, 1).toLocaleString("en", { month: "long" });
}

const regionNames = new Intl.DisplayNames(["en"], { type: "region" });

/** "AU" -> "Australia"; anything Intl does not know stays as the code. */
function countryName(code: string): string {
  try {
    const name = regionNames.of(code);
    return name && name !== code && name !== "Unknown Region" ? name : code;
  } catch {
    return code;
  }
}

/**
 * Own-country and country labels carry a country code ("My country (AU)",
 * "AU"): show the name. Other scopes (CISO scope, regions) are free text
 * where a two-letter token may be a GBU ("HR", "IT"), so they stay as sent.
 */
export function scopeLabel(label: string, key: string): string {
  return key === "OWN_COUNTRY" || key.startsWith("COUNTRY:") ? label.replace(/\b[A-Z]{2}\b/g, countryName) : label;
}

/** The scope as the subtitle names it: "Australia", "Overall", "APAC". */
export function scopeName(scope: ScopeOption): string {
  const own = /^My country \((.+)\)$/.exec(scope.label);
  return scopeLabel(own && scope.key === "OWN_COUNTRY" ? own[1] : scope.label, scope.key);
}

/**
 * `fg` raised to `min`:1 against both card surfaces: the paper colour, and the
 * page background that shows through the dark-mode card gradient.
 */
export function onCard(fg: string, palette: { background: { paper: string; default: string } }, min = 4.5): string {
  return [palette.background.paper, palette.background.default].reduce((c, bg) => ensureContrast(c, bg, min), fg);
}

/** Integer percentages of `counts` that add up to exactly 100 (largest remainder). */
export function percents(counts: number[]): number[] {
  const total = counts.reduce((a, b) => a + b, 0);
  if (total === 0) return counts.map(() => 0);
  const raw = counts.map((c) => (c * 100) / total);
  const out = raw.map(Math.floor);
  const order = raw.map((r, i) => [r - out[i], i]).sort((a, b) => b[0] - a[0]);
  const missing = 100 - out.reduce((a, b) => a + b, 0);
  for (let k = 0; k < missing; k++) out[order[k][1]] += 1;
  return out;
}

/** "1 case", "3 cases"; `many` defaults to `one` + "s". */
export function plural(n: number, one: string, many = `${one}s`): string {
  return `${n.toLocaleString()} ${n === 1 ? one : many}`;
}

/**
 * InputLabel colours for the header pickers. The theme's text.secondary (rest)
 * and primary (focused) fell to 4.0-4.3:1 on the real page background in
 * metal/light/paper (Task 4 sweep): 5:1 against both paper and page leaves room.
 */
export function fieldLabelSx(palette: { text: { secondary: string }; primary: { main: string }; background: { paper: string; default: string } }) {
  return {
    color: onCard(palette.text.secondary, palette, 5),
    "&.Mui-focused": { color: onCard(palette.primary.main, palette, 5) },
  };
}

/** "vs September: +32 (+7%) from 480" (no percentage from a base under 10); "no data" when the previous period has nothing to compare with. */
export function delta(prevLabel: string, current: number, previous: number, hasPrevious: boolean) {
  if (!hasPrevious) return `vs ${prevLabel}: no data`;
  const d = current - previous;
  const sign = d > 0 ? "+" : "";
  const pct = previous >= 10 ? ` (${sign}${Math.round((d / previous) * 100)}%)` : "";
  return `vs ${prevLabel}: ${sign}${d.toLocaleString()}${pct} from ${previous.toLocaleString()}`;
}


/** A duration in seconds as people read it: "45 s", "12 min", "3 h 20 min", "2 d 4 h"; "-" when there is none. */
export function duration(seconds: number | null): string {
  if (seconds === null) return "-";
  const s = Math.round(seconds);
  if (s < 60) return `${s} s`;
  const min = Math.round(s / 60);
  if (min < 60) return `${min} min`;
  const h = Math.floor(min / 60);
  if (h < 24) return min % 60 ? `${h} h ${min % 60} min` : `${h} h`;
  const d = Math.floor(h / 24);
  return h % 24 ? `${d} d ${h % 24} h` : `${d} d`;
}

/** A share as a whole percent; "<1%" for a small non-zero share, "-" when there is no base. */
export function share(part: number, whole: number): string {
  if (whole <= 0) return "-";
  const pct = (part / whole) * 100;
  return part > 0 && pct < 1 ? "<1%" : `${Math.round(pct)}%`;
}
