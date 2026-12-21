import { api } from "@/api/client";
import { endpoints } from "@/api/endpoints";
import type { WorkflowRun } from "@/features/investigation/api";

import type { Definition, Outputs } from "./model";

const base = endpoints.workflows;

export type WorkflowSummary = {
  id: number;
  name: string;
  subject: string;
  shipped: boolean;
  running: boolean;
  number: number | null;
  published_by: string | null;
  published_at: string | null;
  description?: string;
  archived?: boolean;
  edited_by?: string | null;
  edited_at?: string | null;
};
export type WorkflowList = { mode: string; workflows: WorkflowSummary[] };
export type Problem = { block: string; message: string };
export type VersionInfo = { number: number; note: string; published_by: string | null; published_at: string };
export type WorkflowDetail = WorkflowSummary & {
  revision: number;
  /** The saved draft, else the current definition. */
  draft: Definition | null;
  draft_by: string | null;
  draft_at: string | null;
  problems: Problem[];
  versions: VersionInfo[];
};
export type CheckInfo = { key: string; label: string; layer: string; outputs: Outputs[string]; /** One plain line on what the check looks at. */ description?: string };
export type BlocksCatalog = {
  checks: CheckInfo[];
  operators: string[];
  overs: string[];
  joins: string[];
  check_ways: string[];
  max_blocks: number;
  /** The check that has settings of its own: a pattern searched in one part of the mail. */
  regex?: { key: string; fields: string[]; max_pattern: number };
};
export type VersionDefinition = VersionInfo & { definition: Definition };
export type TryResult = WorkflowRun & { reports_expired: boolean };

/** The draft was changed by someone else since it was opened (HTTP 409). */
export class Conflict extends Error {
  constructor(
    message: string,
    public changedBy: string | null,
    public changedAt: string | null,
    public revision: number,
  ) {
    super(message);
  }
}

export function asConflict(error: unknown): Conflict | null {
  const e = error as { isAxiosError?: boolean; response?: { status?: number; data?: Record<string, unknown> } } | null;
  if (!e?.isAxiosError || e.response?.status !== 409) return null;
  const d = e.response.data ?? {};
  return new Conflict(String(d.detail ?? ""), (d.changed_by as string) ?? null, (d.changed_at as string) ?? null, Number(d.revision ?? 0));
}

export const listWorkflows = async (): Promise<WorkflowList> => (await api.get(base)).data;
export const getBlocks = async (): Promise<BlocksCatalog> => (await api.get(`${base}blocks/`)).data;
export const getWorkflow = async (id: number): Promise<WorkflowDetail> => (await api.get(`${base}${id}/`)).data;
export type NewWorkflow = { name: string } & ({ copy_of: number } | { definition: Definition });
export const createWorkflow = async (body: NewWorkflow): Promise<WorkflowDetail> =>
  (await api.post(base, body)).data;
export type WorkflowChanges = { name?: string; description?: string; archived?: boolean };
export const updateWorkflow = async (id: number, changes: WorkflowChanges): Promise<WorkflowDetail> =>
  (await api.patch(`${base}${id}/`, changes)).data;
export const deleteWorkflow = async (id: number) => { await api.delete(`${base}${id}/`); };
export const saveDraft = async (id: number, body: { definition: Definition; revision: number }) =>
  (await api.put(`${base}${id}/draft/`, body)).data as { revision: number; problems: Problem[] };
export const publish = async (id: number, body: { revision: number; note: string }) =>
  (await api.post(`${base}${id}/publish/`, body)).data as { number: number };
export const getVersion = async (id: number, number: number): Promise<VersionDefinition> =>
  (await api.get(`${base}${id}/versions/${number}/`)).data;
export const chooseWorkflow = async (id: number) => { await api.post(`${base}${id}/use/`); };
export const tryWorkflow = async (id: number, caseId: number): Promise<TryResult> =>
  (await api.post(`${base}${id}/try/`, { case_id: caseId })).data;

export const tryPasted = async (id: number, mail: string): Promise<TryResult> =>
  (await api.post(`${base}${id}/try-pasted/`, { mail })).data;

export type ReplayRow = {
  case_id: number; today?: string; level?: string; points?: number; changed?: boolean;
  reports_expired?: boolean; comparable?: boolean; created?: string; error?: string;
};
export type Replay = { state: "running" | "done" | "failed"; total: number; done: number; rows: ReplayRow[] };
export const startReplay = async (id: number, limit: number): Promise<{ job: string; total: number }> =>
  (await api.post(`${base}${id}/replay/`, { limit })).data;
export const getReplay = async (id: number, job: string): Promise<Replay> =>
  (await api.get(`${base}${id}/replay/${job}/`)).data;
