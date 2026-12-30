import { api } from "@/api/client";
import { endpoints } from "@/api/endpoints";

export type AnalyzerHealth = {
  id: number;
  name: string;
  source: string;
  is_active: boolean;
  jobs_24h: number;
  failed_24h: number;
  jobs_7d: number;
  failed_7d: number;
  /** Of the failed: jobs the system gave up waiting for. */
  timed_out_24h: number;
  timed_out_7d: number;
  pending: number;
  oldest_pending_at: string | null;
  last_success_at: string | null;
  last_failure_at: string | null;
};

export type RecentFailure = {
  case_id: number;
  analyzer: string;
  status: string;
  timed_out: boolean;
  created_at: string;
  completed_at: string | null;
};

export type AnalyzerHealthResponse = { generated_at: string; analyzers: AnalyzerHealth[]; failures: RecentFailure[] };

export async function getAnalyzerHealth(): Promise<AnalyzerHealthResponse> {
  const res = await api.get(endpoints.operationsAnalyzers);
  return res.data;
}
