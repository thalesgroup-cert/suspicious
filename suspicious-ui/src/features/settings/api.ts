import { api } from "@/api/client";

export type SettingsSection =
  | "domains_allow"
  | "domains_deny"
  | "campaign_domains_allow"
  | "emails_files_allow"
  | "filetypes_allow"
  | "ips_allow"
  | "ciso_users"
  | "email_feeder"
  | "scoring"
  | "watcher_legit_domains"
  | "watcher_monitored_domains";

export type ListItem = {
  id: string;
  value: string;
  created_at?: string;
  /** Username of whoever added the entry; null when unknown or the list is read-only. */
  added_by?: string | null;
  /** Only the domain allow-list has it: the entry also covers every subdomain. Off unless chosen. */
  include_subdomains?: boolean;
};

/** One add or remove recorded by the backend audit trail (starts when the feature was deployed). */
type ListChange = {
  id: number;
  value: string;
  action: "added" | "removed" | "changed";
  /** Snapshot of the acting user's name; may be empty. */
  username: string;
  created_at: string;
};

export type CisoUser = {
  id: string | number;
  username: string;
  email?: string;
  function?: string;
  gbu?: string;
  country?: string;
  region?: string;
  scope?: string;
};

export type Analyzer = {
  id: number;
  name: string;
  weight: number;
  analyzer_cortex_id: string;
  is_active: boolean;
};

/**
 * Sections that are editable from the frontend.
 * Watcher sections are intentionally excluded because they are read-only.
 */
export type EditableListSection =
  | "domains_allow"
  | "domains_deny"
  | "campaign_domains_allow"
  | "emails_files_allow"
  | "filetypes_allow"
  | "ips_allow";

/**
 * Structured response from POST /settings/list/<section>/.
 *
 * created           — IDs of newly created entries
 * duplicates        — values that already existed in this list (skipped)
 * watcher_conflicts — values already present in the paired Watcher list
 *                     (legit for allow, monitored for deny) — no action needed
 */
type AddItemsResult = {
  created: (string | number)[];
  duplicates: string[];
  watcher_conflicts: string[];
};

type ListResponseSection =
  | "domains_allow"
  | "domains_deny"
  | "campaign_domains_allow"
  | "emails_files_allow"
  | "filetypes_allow"
  | "watcher_legit_domains"
  | "watcher_monitored_domains";

type SectionResponseMap = {
  domains_allow: ListItem[];
  domains_deny: ListItem[];
  campaign_domains_allow: ListItem[];
  emails_files_allow: ListItem[];
  filetypes_allow: ListItem[];
  ips_allow: ListItem[];
  watcher_legit_domains: ListItem[];
  watcher_monitored_domains: ListItem[];
  ciso_users: CisoUser[];
};

type Paginated<T> = { count: number; next: string | null; previous: string | null; results: T[] };

/**
 * Fetch every page of a paginated list endpoint and return the flattened array.
 * The settings UI manages full allow/deny lists with client-side search, so it
 * needs all rows; the backend now bounds each response (page_size up to 1000),
 * so this walks the pages. Tolerates a non-paginated (bare array) response too.
 */
async function fetchAllPages<T>(path: string): Promise<T[]> {
  const out: T[] = [];
  let page = 1;
  for (;;) {
    const res = await api.get(`${path}?page=${page}&page_size=1000`);
    const data = res.data as T[] | Paginated<T>;
    if (Array.isArray(data)) return data;
    out.push(...(data.results ?? []));
    if (!data.next) break;
    page += 1;
  }
  return out;
}

export async function listItems<T extends keyof SectionResponseMap>(
  section: T
): Promise<SectionResponseMap[T]> {
  return fetchAllPages(`/settings/list/${section}/`) as Promise<SectionResponseMap[T]>;
}

export async function addItems(
  section: EditableListSection,
  values: string[]
): Promise<AddItemsResult> {
  const res = await api.post<AddItemsResult>(`/settings/list/${section}/`, { values });
  return res.data;
}

export async function setIncludeSubdomains(
  section: EditableListSection,
  id: string,
  include: boolean
) {
  const res = await api.patch(`/settings/list/${section}/${id}/`, { include_subdomains: include });
  return res.data;
}

export async function removeItem(
  section: EditableListSection,
  id: string
) {
  const res = await api.delete(`/settings/list/${section}/${id}/`);
  return res.data;
}

export async function fetchListHistory(
  section: EditableListSection,
  page: number
): Promise<Paginated<ListChange>> {
  const res = await api.get<Paginated<ListChange>>(`/settings/list/${section}/history/?page=${page}&page_size=20`);
  return res.data;
}

export async function getFeederStatus(): Promise<{ enabled: boolean }> {
  const res = await api.get(`/settings/email-feeder/`);
  return res.data;
}

export async function setFeederStatus(
  enabled: boolean
): Promise<{ enabled: boolean }> {
  const res = await api.patch(`/settings/email-feeder/`, { enabled });
  return res.data;
}

/** Per-subsystem readiness reported by the feeder /health endpoint. */
type FeederHealthChecks = {
  imap?: {
    ok: boolean;
    configured: number;
    healthy: number;
    last_ok: Record<string, number>;
    /** Why a mailbox failed its last read, by name. */
    errors?: Record<string, string>;
  };
  minio?: {
    ok: boolean;
    last_ok: number | null;
  };
};

/** Live runtime status of the email_feeder container (proxied from its /health endpoint). */
export type FeederHealth = {
  online: boolean;
  last_successful_poll: number | null;
  emails_processed_total: number;
  errors_total: number;
  stale_seconds: number;
  stale: boolean;
  checked_at: number;
  error: string | null;
  /** Self-reported status from the feeder ("ok" | "degraded"). null when the feeder is unreachable. */
  feeder_status?: "ok" | "degraded" | null;
  /** Per-subsystem readiness (IMAP, object store). Empty object when the feeder is unreachable. */
  checks?: FeederHealthChecks;
};

export async function getFeederHealth(): Promise<FeederHealth> {
  const res = await api.get(`/feeder/health/`);
  return res.data;
}

export async function listAnalyzers(): Promise<Analyzer[]> {
  return fetchAllPages<Analyzer>(`/settings/analyzers/`);
}

export async function updateAnalyzerWeight(id: number, weight: number) {
  const res = await api.patch(`/settings/analyzers/${id}/`, { weight });
  return res.data;
}

export async function addFromFile(
  section: EditableListSection,
  file: File
): Promise<AddItemsResult> {
  const text = await file.text();
  const values = text
    .split(/[\r\n,;]+/g)
    .map((v) => v.trim())
    .filter(Boolean);

  return addItems(section, values);
}

export const WATCH_FIELDS = ["subject", "body", "sender", "url", "attachment"] as const;
export type WatchField = (typeof WATCH_FIELDS)[number];

export type WatchCondition = { pattern: string; is_regex: boolean; fields: WatchField[] };
/** The patterns a rule has besides its first one; {} = none. */
export type WatchConditions = { join?: "all" | "any"; more?: WatchCondition[] };

export type WatchRule = {
  id: number;
  name: string;
  pattern: string;
  is_regex: boolean;
  /** Empty means every field. */
  fields: WatchField[];
  conditions: WatchConditions;
  enabled: boolean;
  added_by: string | null;
  created_at: string;
  hit_count: number;
  last_hit: string | null;
};

export type WatchRuleInput = WatchCondition & { name: string; conditions?: WatchConditions };
export type WatchRuleTry = Omit<WatchRuleInput, "name"> & { case_id: number };
export type WatchRuleTryResult = { matched: boolean; field: WatchField | null; excerpt: string | null };

export async function testWatchRule(input: WatchRuleTry): Promise<WatchRuleTryResult> {
  return (await api.post("/settings/watch-rules/test/", input)).data;
}

export async function listWatchRules(): Promise<WatchRule[]> {
  return fetchAllPages("/settings/watch-rules/") as Promise<WatchRule[]>;
}

export async function createWatchRule(input: WatchRuleInput): Promise<WatchRule> {
  return (await api.post("/settings/watch-rules/", input)).data;
}

export async function updateWatchRule(id: number, patch: Partial<WatchRuleInput & { enabled: boolean }>): Promise<WatchRule> {
  return (await api.patch(`/settings/watch-rules/${id}/`, patch)).data;
}

export async function deleteWatchRule(id: number): Promise<void> {
  await api.delete(`/settings/watch-rules/${id}/`);
}

export type ConsistencyVerdict = "false_alarm" | "confirmed";

export type ConsistencyFact = { key: string; points: number; reason: string };

export type ConsistencyReviewMark = { verdict: ConsistencyVerdict; reviewer: string | null; reviewed_at: string };

export type ConsistencyReviewRow = {
  case_id: number;
  created: string;
  subject: string;
  sender: string;
  points: number;
  facts: ConsistencyFact[];
  review: ConsistencyReviewMark | null;
};

export type ConsistencyReviewList = {
  days: number;
  counts: { total: number; false_alarm: number; confirmed: number; unreviewed: number };
  /** True when more cases were recorded than the newest ones listed. */
  truncated: boolean;
  results: ConsistencyReviewRow[];
};

/** What the Mail consistency connector recorded in the last `days` days, newest first. */
export async function listConsistencyReview(days: number): Promise<ConsistencyReviewList> {
  return (await api.get("/settings/consistency-review/", { params: { days } })).data;
}

/** Mark a case a false alarm or confirmed; null clears the mark. */
export async function markConsistencyReview(caseId: number, verdict: ConsistencyVerdict | null): Promise<{ case_id: number; review: ConsistencyReviewMark | null }> {
  return (await api.put(`/settings/consistency-review/${caseId}/`, { verdict })).data;
}


/** One analysis option as the backend describes it; the page renders whatever is in this list. */
export type AnalysisOption = {
  key: string;
  group: string;
  label: string;
  help: string;
  kind: "bool" | "int" | "number" | "choice" | "list" | "numbers" | "hours";
  choices: string[];
  minimum: number | null;
  maximum: number | null;
  /** Values that need a confirmation before saving. */
  confirm: string[];
  value: unknown;
  default: unknown;
  changed: boolean;
  last_change: { user: string | null; at: string; reset: boolean } | null;
};

export async function fetchAnalysisOptions(): Promise<AnalysisOption[]> {
  const res = await api.get<{ options: AnalysisOption[] }>(`/settings/analysis/`);
  return res.data.options;
}

export async function saveAnalysisOption(key: string, value: unknown): Promise<AnalysisOption> {
  const res = await api.put<AnalysisOption>(`/settings/analysis/${key}/`, { value });
  return res.data;
}

export async function resetAnalysisOption(key: string): Promise<AnalysisOption> {
  const res = await api.delete<AnalysisOption>(`/settings/analysis/${key}/`);
  return res.data;
}

/** One image of the outgoing mails; `image` is a data URI of what is used now, empty when there is none. */
export type BrandingImage = {
  slot: string;
  label: string;
  help: string;
  image: string;
  uploaded: boolean;
  last_change: { user: string | null; at: string; reset: boolean } | null;
};

export async function fetchBrandingImages(): Promise<BrandingImage[]> {
  const res = await api.get<{ images: BrandingImage[] }>(`/settings/branding/`);
  return res.data.images;
}

export async function uploadBrandingImage(slot: string, file: File): Promise<BrandingImage> {
  const form = new FormData();
  form.append("file", file);
  const res = await api.put<BrandingImage>(`/settings/branding/${slot}/`, form, {
    headers: { "Content-Type": "multipart/form-data" },
  });
  return res.data;
}

export async function resetBrandingImage(slot: string): Promise<BrandingImage> {
  const res = await api.delete<BrandingImage>(`/settings/branding/${slot}/`);
  return res.data;
}

export type Mailbox = {
  id: number;
  name: string;
  enabled: boolean;
  host: string;
  port: number;
  encryption: "tls" | "none";
  login: string;
  folder: string;
  ca_cert: string;
  client_cert: string;
  has_password: boolean;
  has_client_key: boolean;
};

/** What is sent: a password or client key only when it was typed. */
export type MailboxFields = Partial<Omit<Mailbox, "id" | "has_password" | "has_client_key">> & {
  password?: string;
  client_key?: string;
};

export type MailboxCheck = { ok: boolean; step: string; error: string };

export async function fetchMailboxes(): Promise<Mailbox[]> {
  const res = await api.get<{ mailboxes: Mailbox[] }>(`/settings/mailboxes/`);
  return res.data.mailboxes;
}

export async function saveMailbox(id: number | null, fields: MailboxFields): Promise<Mailbox> {
  const res = id === null
    ? await api.post<Mailbox>(`/settings/mailboxes/`, fields)
    : await api.patch<Mailbox>(`/settings/mailboxes/${id}/`, fields);
  return res.data;
}

export async function deleteMailbox(id: number): Promise<void> {
  await api.delete(`/settings/mailboxes/${id}/`);
}

export async function testMailbox(fields: MailboxFields & { id?: number }): Promise<MailboxCheck> {
  const res = await api.post<MailboxCheck>(`/settings/mailboxes/test/`, fields);
  return res.data;
}

export async function fetchFeederOptions(): Promise<AnalysisOption[]> {
  const res = await api.get<{ options: AnalysisOption[] }>(`/settings/feeder-options/`);
  return res.data.options;
}

/** null puts an option back to its default. */
export async function saveFeederOption(key: string, value: unknown): Promise<AnalysisOption> {
  const res = await api.patch<{ options: AnalysisOption[] }>(`/settings/feeder-options/`, { [key]: value });
  return res.data.options.find((o) => o.key === key)!;
}

export async function resetFeederOption(key: string): Promise<AnalysisOption> {
  return saveFeederOption(key, null);
}

export type OutgoingMail = {
  smtp: { server: string; port: number; tls: boolean; username: string; has_password: boolean };
  sender: string;
  content: Record<string, string>;
  templates: Record<string, string>;
  links: Record<string, string>;
  socials: Record<string, string>;
};

/** What is sent: the same shape, with a password only when one was typed. A non-numeric port goes as typed. */
export type OutgoingMailFields = Omit<OutgoingMail, "smtp"> & {
  smtp: { server: string; port: number | string; tls: boolean; username: string; password?: string };
};

export type OutgoingMailTest = { ok: boolean; step: string; error: string; recipient: string };

export async function fetchOutgoingMail(): Promise<OutgoingMail> {
  return (await api.get<OutgoingMail>(`/settings/outgoing-mail/`)).data;
}

export async function saveOutgoingMail(fields: OutgoingMailFields): Promise<OutgoingMail> {
  return (await api.put<OutgoingMail>(`/settings/outgoing-mail/`, fields)).data;
}

export async function testOutgoingMail(fields: OutgoingMailFields): Promise<OutgoingMailTest> {
  return (await api.post<OutgoingMailTest>(`/settings/outgoing-mail/test/`, fields)).data;
}

export type LdapSettings = {
  server_uri: string; bind_dn: string; base_dn: string; filter: string; verify_ssl: boolean; ca_certificate: string;
};
export type OidcSettings = {
  server_url: string; client_id: string; scopes: string; redirect_uri: string; ca_certificate: string;
};
export type SignIn = {
  ldap: LdapSettings & { has_password: boolean };
  oidc: OidcSettings & { has_secret: boolean };
  redirect_uri: string;
};
export type SignInFields = {
  ldap: LdapSettings & { bind_password?: string };
  oidc: OidcSettings & { client_secret?: string };
};
export type SignInTest = { ok: boolean; step: string; error: string };

export async function fetchSignIn(): Promise<SignIn> {
  return (await api.get<SignIn>(`/settings/sign-in/`)).data;
}

export async function saveSignIn(fields: SignInFields): Promise<SignIn> {
  return (await api.put<SignIn>(`/settings/sign-in/`, fields)).data;
}

export async function testSignIn(kind: "ldap" | "oidc", fields: SignInFields, username = ""): Promise<SignInTest> {
  return (await api.post<SignInTest>(`/settings/sign-in/test/${kind}/`, { ...fields, username })).data;
}

export type StorageBucket = { purpose: string; name: string };
export type StorageInfo = {
  provider: string; endpoint: string; public_address: string; region: string; secure: boolean; sign_in: string; universe_domain: string; buckets: StorageBucket[];
  form?: StorageSetup; // superusers only
};
export type StorageResult = StorageBucket & { result: "ok" | "missing" | "failed" | "skipped"; detail: string };
export type StorageTest = { error: string; buckets: StorageResult[] };

export async function fetchStorage(): Promise<StorageInfo> {
  return (await api.get<StorageInfo>(`/settings/storage/`)).data;
}

export type StorageSetup = {
  provider: "s3" | "gcs";
  s3: { endpoint: string; secure: boolean; region: string; credentials: string; access_key: string;
        public_endpoint: string; public_secure: boolean };
  gcs: { project: string; location: string; credentials: string; universe_domain: string;
         signing_service_account_email: string };
  buckets: Record<string, string>;
  locked: string[]; has_secret_key: boolean; has_service_account_json: boolean; can_save_secrets: boolean;
  bundle_host: string;
};

export async function saveStorage(body: object): Promise<StorageInfo> {
  return (await api.put<StorageInfo>(`/settings/storage/`, body)).data;
}

export async function testStorage(): Promise<StorageTest> {
  return (await api.post<StorageTest>(`/settings/storage/test/`)).data;
}
