import { api } from "@/api/client";

export type SubmissionStatus =
  | "NEW"
  | "IN_PROGRESS"
  | "DONE"
  | "CHALLENGED"
  | "UNKNOWN";

export type SubmissionType =
  | "FILE"
  | "MAIL"
  | "URL"
  | "IP"
  | "HASH"
  | "UNKNOWN";

export type SubmissionResult =
  | "SAFE"
  | "INCONCLUSIVE"
  | "UNCHALLENGED"
  | "ALLOW_LISTED"
  | "FAILURE"
  | "SUSPICIOUS"
  | "DANGEROUS"
  | "UNKNOWN";

type AnalyzerTargetKind =
  | "URL"
  | "DOMAIN"
  | "MAIL"
  | "HASH"
  | "FILE"
  | "IP"
  | "MAIL_BODY"
  | "MAIL_HEADER"
  | "UNKNOWN";

export type SubmissionRow = {
  id: number;
  status: SubmissionStatus;
  artifact: string;
  created_at: string;
  tests_done: number;
  type: SubmissionType;
  result: SubmissionResult;
  is_challengeable?: boolean;
  is_challenged?: boolean;
  /** Relative URL to the rendered .eml→png preview, or null when absent / not a mail. */
  mail_preview_url?: string | null;
};

export type SubmissionAnalyzerReport = {
  id: number;
  cortex_job_id: string | null;
  type: string;
  status: string;
  analyzer_name: string;
  analyzer_id: string;
  level: string | null;
  confidence: number | null;
  score: number | null;
  category: string | null;
  categories: string[];
  report_summary: unknown;
  report_taxonomy: unknown;
  report_full?: unknown;
  target: {
    kind: AnalyzerTargetKind;
    id: number | null;
    value: string | null;
  };
  created_at: string;
  allow_listed?: boolean;
  pre_allowlist?: {
    level?: string | null; score?: number | null; confidence?: number | null; category?: string | null;
  } | null;
};

type SubmissionRawDetails = {
  case: Record<string, unknown>;
  fileOrMail: {
    id: number;
    file_id: number | null;
    mail_id: number | null;
  } | null;
  nonFileIocs: {
    id: number;
    url_id: number | null;
    ip_id: number | null;
    hash_id: number | null;
  } | null;
  analyzer_report_ids: number[];
};

export type SubmissionCaseInfos = {
  score: number | null;
  confidence: number | null;
  classification: string;
  score_ai: number | null;
  confidence_ai: number | null;
  classification_ai: string;
  category_ai: string | null;
};

export type UrlArtifact = {
  id: number;
  address: string;
  analysis_status: "pending" | "analyzed" | "reused" | "skipped";
  interestingness: number;
  canonical_key: string;
  analyzed_url_id: number | null;
};

export type AiAssessment = {
  result: string;
  sub_class: string;
  tier: "high" | "medium" | "low" | "";
  runner_up: { result: string } | null;
  model_version: string;
  analysed_at: string;
  reads: string;
  similar_cases: {
    case_id: number | null;
    similarity: number | null;
    label: string | null;
    provenance: string | null;
  }[];
  // labels and members_disagree come only for elevated viewers (absent for a reporter)
  campaign: {
    ref: string;
    size: number;
    labels?: Record<string, number>;
    members_disagree?: boolean;
  } | null;
  cross_check: null | { facts: { kind: "rule" | "source" | "list"; text: string }[]; disagrees: boolean };
};

/** AI-written summary of the case, checked against its verdict; null when none matches the current verdict. */
export type CaseNarration = {
  text: string;
  model: string;
  generated_at: string;
};

export type SubmissionDetails = SubmissionRow & {
  ai_assessment?: AiAssessment | null;
  narration?: CaseNarration | null;
  analyzer_reports: SubmissionAnalyzerReport[];
  case_infos?: SubmissionCaseInfos;
  raw?: SubmissionRawDetails;
  url_artifacts?: UrlArtifact[];
};

export type SubmissionOrdering =
  | "created_at"
  | "-created_at"
  | "id"
  | "-id"
  | "status"
  | "-status"
  | "result"
  | "-result";

export type PaginatedSubmissionsResponse = {
  count: number;
  next: string | null;
  previous: string | null;
  results: SubmissionRow[];
};

type ListSubmissionsParams = {
  mine?: boolean;
  ordering?: SubmissionOrdering;
  page?: number;
  page_size?: number;
  search?: string;
  status?: SubmissionStatus;
  type?: SubmissionType;
  result?: SubmissionResult;
  from_date?: string;
  to_date?: string;
};

export async function listSubmissions(
  params: ListSubmissionsParams = {}
): Promise<PaginatedSubmissionsResponse> {
  const res = await api.get("/submissions/", { params });
  return res.data;
}

export async function getSubmissionDetails(id: number): Promise<SubmissionDetails> {
  const res = await api.get(`/submissions/${id}/`);
  return res.data;
}

export async function challengeSubmission(
  id: number,
  body: { proposed_result: "Safe" | "Dangerous"; reason?: string },
): Promise<{ detail: string }> {
  const res = await api.post(`/submissions/${id}/challenge/`, body);
  return res.data;
}

type PushToTheHiveResponse = {
  status: "created" | "updated";
  alert_id: string;
  alert_url: string;
};

export async function pushSubmissionToTheHive(
  id: number,
): Promise<PushToTheHiveResponse> {
  const res = await api.post<PushToTheHiveResponse>(`/submissions/${id}/ticket/`);
  return res.data;
}

type AnalyzeUrlResponse = { status: string; url_id: number };

export async function analyzeUrl(
  submissionId: number,
  urlId: number,
): Promise<AnalyzeUrlResponse> {
  const res = await api.post<AnalyzeUrlResponse>(
    `/submissions/${submissionId}/urls/${urlId}/analyze/`,
  );
  return res.data;
}

export type AboutDomainFact = {
  kind: "monitored" | "legitimate" | "detection";
  domain: string;
  rating?: number | null;
  rating_label?: string;
  details?: Record<string, string | number | boolean>;
  status?: string;
  source?: string;
  corporate?: string;
};

export type AboutDomain = {
  domain: string;
  url_ids: number[];
  lines: string[];
  /** Analysts only: what Watcher holds on the domain. */
  details?: AboutDomainFact[];
};

/** One host of the case (a link, a domain found in the mail, or the sender) that Watcher knows, with where it came from. */
export type AboutIndicator = {
  domain: string;
  sources: { kind: "url" | "domain" | "sender"; value: string }[];
  lines: string[];
  details?: AboutDomainFact[];
};

export type AboutDomains = { enabled: boolean; elevated: boolean; domains: AboutDomain[]; indicators: AboutIndicator[] };

/** What Watcher knows about the domains of a submission's links; `enabled` is false unless both Watcher connectors are on. */
export async function getAboutDomains(submissionId: number): Promise<AboutDomains> {
  const res = await api.get<Partial<AboutDomains>>(`/submissions/${submissionId}/about-domains/`);
  const d = res.data ?? {};
  return {
    enabled: d.enabled === true,
    elevated: d.elevated === true,
    domains: Array.isArray(d.domains)
      ? d.domains.filter((x): x is AboutDomain => !!x && typeof x.domain === "string" && Array.isArray(x.url_ids))
          .map((x) => ({ ...x, lines: Array.isArray(x.lines) ? x.lines : [] }))
      : [],
    indicators: Array.isArray(d.indicators)
      ? d.indicators.filter((x): x is AboutIndicator => !!x && typeof x.domain === "string" && Array.isArray(x.sources))
          .map((x) => ({ ...x, lines: Array.isArray(x.lines) ? x.lines : [] }))
      : [],
  };
}
