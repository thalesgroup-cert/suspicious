import { api } from "@/api/client";
import { endpoints } from "@/api/endpoints";

const OUTCOME_KEYS = ["safe", "inconclusive", "suspicious", "dangerous", "failure"] as const;
const TYPE_KEYS = ["MAIL", "FILE", "URL", "IP", "HASH", "IOC", "UNKNOWN"] as const;

export type Outcomes = Record<(typeof OUTCOME_KEYS)[number], number>;
export type ByType = Record<(typeof TYPE_KEYS)[number], number>;
export type ScopeOption = { key: string; label: string };
export type LabelValue = { label: string; value: number };

/** Seconds; null when no case of the month could be measured. */
export type Spread = { median: number | null; p90: number | null; n: number };

/** How fast and how hands-free triage was. */
export type Triage = {
  time_to_verdict: Spread;
  time_to_report: Spread;
  finished: number;
  handled_without_analyst: number;
  challenged: number;
  campaigns: { count: number; largest: number; cases: number };
};

/** What re-analysing finalised cases found (living verdict). Empty while the feature is off. */
export type Reassessment = {
  /** Cases looked at again at least once. */
  rechecked: number;
  /** Of those, cases where the new analysis found another verdict (in log mode nothing is applied). */
  would_change: number;
  /** Cases whose verdict was raised and applied. */
  escalated: number;
  recent: Array<{ case_id: number; at: string; previous: string; now: string }>;
};

export type DashboardSummary = {
  month: number;
  year: number;
  scope: ScopeOption;
  /** Cases created in the month, in the scope. */
  reports: number;
  /** Of `reports`, the simulated phishing exercises. */
  exercises: number;
  /** Finished cases only (a verdict exists). */
  outcomes: Outcomes;
  in_progress: number;
  by_type: ByType;
  reporters: number;
  new_users: number;
  previous: { reports: number; outcomes: Outcomes; triage: Triage };
  triage: Triage;
  reassessment: Reassessment;
  trend: Array<{ week_start: string; reports: number }>;
  /** Reporter names: only for CERT/Admin/CISO, null for everyone else. */
  top_reporters: LabelValue[] | null;
};

export type DashboardScopes = { default: string; options: ScopeOption[] };

type GetDashboardSummaryParams = {
  month: number;
  year: number;
  scope?: string;
};

type Raw = Record<string, unknown> | null | undefined;

function num(value: unknown): number {
  return typeof value === "number" && Number.isFinite(value) ? value : 0;
}

function counts<K extends string>(keys: readonly K[], raw: unknown): Record<K, number> {
  const src = (raw ?? {}) as Record<string, unknown>;
  return Object.fromEntries(keys.map((k) => [k, num(src[k])])) as Record<K, number>;
}

function spread(raw: unknown): Spread {
  const o = (raw ?? {}) as Record<string, unknown>;
  const sec = (v: unknown) => (typeof v === "number" && Number.isFinite(v) ? v : null);
  return { median: sec(o.median), p90: sec(o.p90), n: num(o.n) };
}

function triage(raw: unknown): Triage {
  const o = (raw ?? {}) as Record<string, unknown>;
  const c = (o.campaigns ?? {}) as Record<string, unknown>;
  return {
    time_to_verdict: spread(o.time_to_verdict),
    time_to_report: spread(o.time_to_report),
    finished: num(o.finished),
    handled_without_analyst: num(o.handled_without_analyst),
    challenged: num(o.challenged),
    campaigns: { count: num(c.count), largest: num(c.largest), cases: num(c.cases) },
  };
}

function reassessment(raw: unknown): Reassessment {
  const o = (raw ?? {}) as Record<string, unknown>;
  const recent = Array.isArray(o.recent) ? o.recent : [];
  return {
    rechecked: num(o.rechecked),
    would_change: num(o.would_change),
    escalated: num(o.escalated),
    recent: recent
      .filter((r) => typeof r?.case_id === "number")
      .map((r) => ({
        case_id: r.case_id as number,
        at: typeof r.at === "string" ? r.at : "",
        previous: typeof r.previous === "string" ? r.previous : "",
        now: typeof r.now === "string" ? r.now : "",
      })),
  };
}

function labelValues(raw: unknown): LabelValue[] {
  if (!Array.isArray(raw)) return [];
  return raw
    .map((item) => ({ label: typeof item?.label === "string" ? item.label : "", value: num(item?.value) }))
    .filter((item) => item.label.length > 0);
}

function scopeOption(raw: unknown): ScopeOption | null {
  const o = raw as Raw;
  return typeof o?.key === "string" && typeof o?.label === "string" ? { key: o.key, label: o.label } : null;
}

const OVERALL: ScopeOption = { key: "ALL", label: "Overall" };

function normalizeDashboardSummary(data: Raw): DashboardSummary {
  const d = data ?? {};
  const previous = (d.previous ?? {}) as Raw;
  const trend = Array.isArray(d.trend) ? d.trend : [];
  return {
    month: num(d.month),
    year: num(d.year),
    scope: scopeOption(d.scope) ?? OVERALL,
    reports: num(d.reports),
    exercises: num(d.exercises),
    outcomes: counts(OUTCOME_KEYS, d.outcomes),
    in_progress: num(d.in_progress),
    by_type: counts(TYPE_KEYS, d.by_type),
    reporters: num(d.reporters),
    new_users: num(d.new_users),
    triage: triage(d.triage),
    reassessment: reassessment(d.reassessment),
    previous: { reports: num(previous?.reports), outcomes: counts(OUTCOME_KEYS, previous?.outcomes), triage: triage(previous?.triage) },
    trend: trend
      .filter((p) => typeof p?.week_start === "string")
      .map((p) => ({ week_start: p.week_start as string, reports: num(p.reports) })),
    top_reporters: Array.isArray(d.top_reporters) ? labelValues(d.top_reporters) : null,
  };
}

export async function getDashboardSummary(params: GetDashboardSummaryParams): Promise<DashboardSummary> {
  const res = await api.get(endpoints.dashboardSummary, { params });
  return normalizeDashboardSummary(res.data);
}

export async function getDashboardScopes(): Promise<DashboardScopes> {
  const res = await api.get(endpoints.dashboardScopes);
  const raw = (res.data ?? {}) as Raw;
  const options = (Array.isArray(raw?.options) ? raw.options : [])
    .map(scopeOption)
    .filter((o): o is ScopeOption => o !== null);
  if (options.length === 0) options.push(OVERALL);
  const fallback = options.some((o) => o.key === "ALL") ? "ALL" : options[0].key;
  const def = typeof raw?.default === "string" && options.some((o) => o.key === raw.default) ? raw.default : fallback;
  return { default: def, options };
}
