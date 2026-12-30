export type Tone = "none" | "ok" | "warning" | "error";

const MIN_JOBS = 5; // below this a failure rate says nothing
const WARN = 0.1;
const FAIL = 0.25;

export function failureTone(jobs: number, failed: number): Tone {
  if (jobs < MIN_JOBS) return "none";
  const rate = Math.round((failed / jobs) * 100) / 100; // the tone follows the rounded percentage that is printed
  return rate >= FAIL ? "error" : rate >= WARN ? "warning" : "ok";
}

export const percent = (jobs: number, failed: number) => `${Math.round((failed / jobs) * 100)}%`;

/** "25 min", "3 h", "2 d": how long before `now` the time was. */
export function ageText(iso: string, now: string): string {
  const minutes = Math.max(0, Math.floor((Date.parse(now) - Date.parse(iso)) / 60_000));
  if (minutes < 60) return `${minutes} min`;
  if (minutes < 48 * 60) return `${Math.floor(minutes / 60)} h`;
  return `${Math.floor(minutes / 1440)} d`;
}
