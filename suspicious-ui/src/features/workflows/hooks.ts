import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useSnackbar } from "notistack";

import * as api from "./api";
import type { Definition } from "./model";
import { workflowKeys } from "./queryKeys";

export const useWorkflows = () => useQuery({ queryKey: workflowKeys.all, queryFn: api.listWorkflows, retry: false });
export const useBlocks = () =>
  useQuery({ queryKey: workflowKeys.blocks(), queryFn: api.getBlocks, retry: false, staleTime: 300_000 });
export const useWorkflowDetail = (id: number) =>
  useQuery({ queryKey: workflowKeys.one(id), queryFn: () => api.getWorkflow(id), retry: false, enabled: Number.isFinite(id) });
export const useVersion = (id: number, number: number | null) =>
  useQuery({
    queryKey: workflowKeys.version(id, number ?? 0),
    queryFn: () => api.getVersion(id, number as number),
    retry: false,
    enabled: number !== null,
  });

function message(error: unknown): string {
  const data = (error as { response?: { data?: { detail?: unknown } } })?.response?.data;
  return typeof data?.detail === "string" ? data.detail : "The request failed.";
}

/** A write refreshes every workflow query. A 409 is shown by the page (who changed it), never as a toast. */
function useWrite<V, R>(fn: (v: V) => Promise<R>, toastErrors = true) {
  const qc = useQueryClient();
  const { enqueueSnackbar } = useSnackbar();
  return useMutation({
    mutationFn: (v: V) => fn(v), // not fn itself: react-query passes a second argument
    onSuccess: () => qc.invalidateQueries({ queryKey: workflowKeys.all }),
    onError: (e) => {
      if (toastErrors && !api.asConflict(e)) enqueueSnackbar(message(e), { variant: "error" });
    },
  });
}

export const useCreate = () => useWrite(api.createWorkflow, false); // the dialog shows the refusal
/** `toast` false: the caller shows the refusal itself. */
export const useUpdate = (toast = true) =>
  useWrite((v: { id: number; changes: api.WorkflowChanges }) => api.updateWorkflow(v.id, v.changes), toast);
export function useDelete() {
  const qc = useQueryClient();
  const { enqueueSnackbar } = useSnackbar();
  return useMutation({
    mutationFn: (id: number) => api.deleteWorkflow(id),
    // the list only: refetching the deleted workflow, still on screen, would be a 404
    onSuccess: () => qc.invalidateQueries({ queryKey: workflowKeys.all, exact: true }),
    onError: (e) => enqueueSnackbar(message(e), { variant: "error" }),
  });
}
export const useSave = () =>
  useWrite((v: { id: number; definition: Definition; revision: number }) =>
    api.saveDraft(v.id, { definition: v.definition, revision: v.revision }));
export const usePublish = () =>
  useWrite((v: { id: number; revision: number; note: string }) => api.publish(v.id, { revision: v.revision, note: v.note }));
export const useChoose = () => useWrite((id: number) => api.chooseWorkflow(id));
export type TryInput = { id: number; caseId: number } | { id: number; mail: string };
export const useTry = () =>
  useMutation({ mutationFn: (v: TryInput) => ("mail" in v ? api.tryPasted(v.id, v.mail) : api.tryWorkflow(v.id, v.caseId)) });
export const useStartReplay = () =>
  useMutation({ mutationFn: (v: { id: number; limit: number }) => api.startReplay(v.id, v.limit) });
/** Polls a replay until it is done or failed. */
export const useReplay = (id: number, job: string | null) =>
  useQuery({
    queryKey: [...workflowKeys.one(id), "replay", job] as const, queryFn: () => api.getReplay(id, job as string),
    enabled: job !== null, retry: false,
    refetchInterval: (q) => (q.state.data && q.state.data.state !== "running" ? false : 1500),
  });
