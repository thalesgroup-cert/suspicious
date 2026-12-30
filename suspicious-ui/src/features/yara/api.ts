import { api } from "@/api/client";
import { endpoints } from "@/api/endpoints";

const base = endpoints.yaraRules;

export type YaraRule = {
  id: number; name: string; enabled: boolean; revision: number; updated_by: string | null; updated_at: string;
};
export type YaraChange = { action: string; by: string | null; at: string; name: string; text: string; enabled: boolean };
export type YaraRuleDetail = YaraRule & { text: string; history: YaraChange[] };
export type YaraRules = { rules: YaraRule[]; max_rules: number; max_text: number };
export type YaraTry = { matched: boolean; results: { item: string; status: string; detail: string; matches: number }[] };
export type YaraChanges = { revision: number; name?: string; text?: string; enabled?: boolean };

export const listRules = async () => (await api.get<YaraRules>(base)).data;
export const getRule = async (id: number) => (await api.get<YaraRuleDetail>(`${base}${id}/`)).data;
export const createRule = async (rule: { name: string; text: string; enabled: boolean }) =>
  (await api.post<YaraRuleDetail>(base, rule)).data;
export const updateRule = async (id: number, changes: YaraChanges) =>
  (await api.patch<YaraRuleDetail>(`${base}${id}/`, changes)).data;
export const deleteRule = async (id: number) => { await api.delete(`${base}${id}/`); };
export const tryRule = async (text: string, caseId: number) =>
  (await api.post<YaraTry>(`${base}try/`, { text, case_id: caseId })).data;
