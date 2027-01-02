# connectors

Plugin framework every integration with an external system is built on. The
thirteen built-in connectors are `thehive`, `misp`, `watcher`, `smtp_notify`,
`chromadb`, `ai_narration`, `case_search`, `elastic_siem`, `xsoar`,
`ai_model`, `case_assistant`, `ocsf` and `cortex`. The framework provides registry, event dispatch, retry + circuit breaker, and a
`ConnectorDelivery` audit ledger.

See [`Suspicious/Suspicious/connectors/README.md`](https://github.com/thalesgroup-cert/suspicious/blob/main/Suspicious/Suspicious/connectors/README.md)
for the framework internals and the built-in connector table, and
[Connectors (author guide)](../../connectors.md) for writing a new one.

## Analysis engines

A connector whose manifest sets `provides="analysis"` is an analysis engine. `connectors/engines.py`
is the only code the pipeline calls to start analyzer jobs and read their results; Cortex is the
first engine. An engine implements four operations and never touches the database:

| Operation | Returns |
|---|---|
| `catalog(data_type=None, name=None)` | the analyzers it offers (`CatalogEntry`: id, name, data types) |
| `start(analyzer, data_type, value)` | a `StartResult` (external job id, and optionally a finished result), or `None` for a routine refusal |
| `fetch(job_id)` | a `FetchResult` in one of three states, below |
| `webhook(headers, payload)` (optional) | the job ids an authenticated callback announces; `None` when the caller is not authenticated |

`fetch` has three outcomes. **result**: a status (`Waiting`, `InProgress`, `Success`, `Failure`)
and, on success, `summary` (with `taxonomies`) and `full`, stored and scored as Cortex reports
always were. **gone**: the engine says the job no longer exists; the row becomes `Deleted`.
**unknown**: the engine could not be reached (network error, open breaker); the row is left alone
and a later pass retries. An engine must never answer "gone" for a job it merely could not reach.

- **One engine or many.** Any number of `analysis` connectors may be enabled; `analysis` is the
  only `provides` kind (the `mail_ai` provider slot and its one-per-kind rule are gone).
  `engines.dispatch` asks every enabled engine for its
  catalogue and starts the analyzers the selection policy picks (roles from
  `integrations.cortex.analyzers.*`, whichever engine offers the name), so one case can hold rows
  from several engines and reconcile waits until all of them are closed. With none enabled,
  dispatch writes no rows and the case finalises as "no analyzer applicable". A **disabled**
  engine starts nothing, but its pending rows are still fetched, so a case in flight completes.
- **Name ownership.** `Analyzer.source` names the connector that owns the row; `Analyzer.name`
  stays unique. An engine offering a name another source owns is skipped (logged) by both the
  catalogue sync and dispatch, and the sync deactivates only its own rows. Two exceptions: the
  catalogue sync never creates or claims the row named like the AI role
  (`integrations.cortex.analyzers.ai`), and at dispatch a non-Cortex engine's entry that declares
  `mail_archive` adopts an existing row of its name from any source (source set to the engine, id kept), as
  does any entry for a row of the old provider path (`provider:` id). Cortex keeps its raw
  ids; any other engine stores `<connector>:<id>` in `analyzer_cortex_id` and `<connector>-<id>`
  in `cortex_job_id`.
- **Webhook.** `POST /api/connectors/<name>/webhook/` is the generic route: the engine
  authenticates the call itself, announced job ids are deduplicated in cache and the owning cases
  are reconciled. `/api/cortex/webhook/` forwards to it, so Cortex's webhook URL and secret are
  unchanged. A disabled engine's webhook is still accepted.
- **Stale jobs.** `fail_stale_jobs` fails a pending row once it is older than its own engine's
  `stale_job_timeout_seconds` (7200 when absent or when the engine is no longer registered).
- **Delivery ledger.** A `ConnectorDelivery` row (event `start`) is written for each **failed**
  start only, with the analyzer name and the exception class. A successful start is recorded by its
  `CaseAnalyzerJob`; a refusal (the engine declined the input) is a log line, and fetches are not
  recorded.
- **General-purpose engines.** `Connector.general_purpose` (default `True`) marks an engine that
  can analyse any observable. Only a general-purpose engine counts for the "last enabled analysis
  connector" guard: disabling it without another enabled, configured general-purpose engine needs
  `force: true` (409 `last_analysis_connector`). A partial engine (`general_purpose = False`, such
  as `ai_model`) is never guarded and never counts as a fallback.

### Deferred jobs

An engine whose work runs inside Suspicious rather than on a remote service (today `ai_model`)
answers `start` with `StartResult(job_id, deferred=True)`. Three more hooks complete the contract:

| Hook | Called |
|---|---|
| `run(job_id, data_type, value)` | in a Celery worker by `connectors.tasks.run_engine_job`; returns a `FetchResult` in state `result` whose `payload` carries the engine's own result |
| `on_started(case, analyzer_name)` | right after the deferred row is written, in its own savepoint; the place for the case's "no result yet" state |
| `on_result(case, analyzer_name, result)` | when `run` gave a result, inside the transaction that closes the row, in a savepoint |

`engines.dispatch` writes a pending `CaseAnalyzerJob` row with no `AnalyzerReport` (id
`<connector>-<job id>`), calls `on_started` and queues `run_engine_job` on commit. The task runs
`run` under the engine's circuit breaker; a retryable `ProviderUnavailable` is retried twice
(5 s, then 10 s, each plus up to 3 s of jitter), anything else closes the row as `Failure` at once. A conditional
UPDATE claims the row, so a redelivered task closes nothing twice. It then calls `on_result`,
writes a `ConnectorDelivery` row (event `analyze`, `success` or `failed`, the payload's `reason`
in `error`) and queues reconcile. An engine disabled after the start still runs its started jobs.
A row closed without a result (`fail_stale_jobs`, a lost enqueue, a dead worker, an engine that
cannot be built) never reaches `on_result`. `refresh` skips report-less rows: only their task
closes them, so a deferred engine needs no `fetch`.

The `mail_archive` data type is the case's mail archive; its value is the case id. It is no
observable: only an analyzer whose `CatalogEntry.data_types` declares `mail_archive` and whose
name is the AI role (`integrations.cortex.analyzers.ai`, default `AI_Mail_Analyzer`) is started
on it. Every deferred job of this release is a `mail_archive` job.

Rows opened by the retired `mail_ai` provider slot (`provider-<hex>` ids, no report) are no longer
forwarded: the one-release Celery task `connectors.tasks.run_provider_analysis` is removed. Such a row
still pending closes through `fail_stale_jobs` like any stale job (up to 2 h, and the mail finalises
without the AI vote), so upgrade through 1.9.0 or let the Celery queue drain first.

## Events

Connectors subscribe to case events in their manifest (`events`) and implement the matching hook. `CaseEvent` carries
`event`, `case_id`, `status`, `results`, `final_score`, `confidence`, `reporter_email`, `created_at` and, on some events,
`campaign_id` or `previous_results`.

| Event | Fired when | Hook |
|---|---|---|
| `case_created` | the case row exists | `on_case_created` |
| `case_finalised` | the first analysis is done and the case is `FINALIZED` | `on_case_finalised` |
| `case_modified` | an analyst changes the verdict | `on_case_modified` |
| `campaign_updated` | a case joins or changes a campaign | `on_campaign_updated` |
| `case_reassessed` | a re-analysis (`scoring.recheck_mode = enforce`) raised a finalised case to Suspicious or Dangerous; `results` is the new verdict and `previous_results` the one before | `on_case_reassessed` |

`case_finalised` is never fired twice for a case: a re-analysis uses `case_reassessed`. `smtp_notify` listens to it and mails
the reporter, who may have acted on the first verdict ("analysed again", with the old verdict and a link to the case).
Which connectors act on it:

| Connector | On `case_reassessed` |
|---|---|
| `smtp_notify` | mails the reporter |
| `misp` | the same idempotent update as at finalisation: objects already in the event are skipped, the `level::` detection tag is replaced (an event never carries both `level::SAFE` and `level::DANGEROUS`), and a case now Suspicious or Dangerous feeds the secondary monthly event |
| `elastic_siem` | indexes the document with `action: case_reassessed`, so a case that was below `min_verdict` is created, and one already there is overwritten |
| `xsoar` | opens the incident when the case now reaches `min_verdict`; a case that already has one is left as it is (an existing incident is not updated) |
| blocklist feed | needs no hook: it reads `Case.results` and each indicator's level when a proxy asks for the list, so an escalated case appears in the next answer |

## cortex

Category Analysis, provides `analysis`, enabled by default. Config is the existing
`integrations.cortex` section (`url`, `api_key`, `webhook_secret`, `stale_job_timeout_seconds`,
`analyzers.*`), so `settings.json` needs no change. The connector starts, fetches and announces
Cortex jobs through the engine layer above, syncs the analyzer catalogue
into the `Analyzer` table every 60 s (the old `sync-cortex` beat entry is gone; the `sync_cortex`
task forwards to it) and reports health from `GET <url>/api/analyzer` with the API key, so a rejected key shows
as not ok. The health detail also lists configured `analyzers.*` roles Cortex does not offer,
the inactive analyzer count, jobs pending over 30 minutes and the age of the last webhook (an
early sign of a broken callback). A failed sync is a failed delivery and is retried, except a
rejected API key, which waits for an operator. The
webhook reads `webhook_secret` from the connector config, so an edit applies without a restart.
Unconfigured, it reports not ok and the sync does nothing. Disabling the cortex connector stops
all new Cortex analysis. Disabling the last enabled `analysis` connector needs
`"force": true` on `PATCH /api/connectors/<name>/` (otherwise 409, code `last_analysis_connector`).

A Cortex outage shows in the connector health, the `cortex` breaker state and the logs, but not as
failed-start deliveries: the catalogue lookup fails quietly, so nothing reaches `start`. Failed-start
rows appear for intermittent errors, auth failures and similar.

- **Upgrade:** before upgrading, check that Settings > Connectors shows Cortex **enabled**. Until
  this release the flag only gated the analyzer sync, so a Cortex connector switched off then now
  stops all new Cortex analysis. The webhook URL and secret are unchanged.
- On upgrade, disable any old Cortex-side `AI_Mail_Analyzer` analyzer in Cortex. Otherwise the sync logs an ERROR about it every minute, because the row now belongs to the `ai_model` connector.
- `/api/cortex/webhook/` reads its secret through the runtime config layer (Vault-backed, cached 60 s) instead of only at boot, and falls back to `CORTEX_WEBHOOK_SECRET` when that config cannot be read.

## fixture_engine

Category Analysis, provides `analysis`, off by default. A fake engine for tests and dev stacks: it
answers instantly from the analysed value itself, with no network and no database. **Never enable
it in production.**

- **Inert until `confirm_fixture` is exactly the boolean `true`.** While it is not, `catalog`
  offers nothing, `start` does nothing, the health check reports it inert and every catalog call
  logs one warning. Enabling the connector in Settings alone does nothing. Why: an enabled fixture
  engine would mark everything it does not recognise as safe.
- **Verdict markers.** A case-insensitive substring of the string the engine receives:
  `malicious`, `phish`, `evil` give malicious; `suspicious` gives suspicious; anything else is
  safe; the most severe marker wins. For a file that string is `/tmp/<temporary name>` as dispatch
  passes it, not the original file name. For a mail body the engine only sees that path, never the
  body text. The hash row of an attachment always scores safe (no marker can match a hash).
- **Analyzers offered.** By data type (url, domain, ip, hash, mail): `Fixture_Reputation_1_0`.
  By name only (role analyzers): `Fixture_Yara_1_0` (file, mail_body), `Fixture_FileInfo_1_0`
  (file), `Fixture_Sandbox_1_0` (file), `Fixture_Header_1_0` (mail_header).
- **Blast radius if confirmed beside Cortex in production.**
  - On the IOC-group road (`score_observable`) its analyzers are tier 3, so a fixture "safe"
    cannot override a real tier-1 or tier-2 malicious, and a lone tier-3 malicious is capped at
    Suspicious.
  - On the single URL, file and mail roads (`score_case`, which ignores tier) every fixture "safe"
    report adds to the number of scored reports and so raises the bar for Dangerous, which needs at
    least `max(1, scored // 3)` malicious reports. Example: 5 real reports with 1 malicious is
    Dangerous; adding 3 fixture safe reports makes 8 scored and needs 2, so the case can fall to a
    lower band. A lone fixture "malicious" on that road turns a case Dangerous, so any production
    URL containing `phish` or `evil` would be flagged.
- **Leftovers.** After you unconfirm or disable the engine, its `Fixture_*` `Analyzer` rows keep
  weight 0.2 and `is_active` true, and are never deactivated. The analyzer weight guard counts
  active rows that have reports of a kind, so on a database where the fixture engine once ran,
  setting the last real analyzer of a kind to weight 0 can pass the guard. Never run the fixture
  engine on a database you keep (or delete its `Fixture_*` analyzers first).
- Every stored report is visibly fake: analyzer names start with `Fixture_`, and the confirmed
  health detail says "dev only".

### Running without Cortex (dev)

1. In Settings > Connectors, enable `fixture_engine` and set `confirm_fixture` to true.
2. Disable `cortex`. The last-engine guard counts the fixture engine only while it is enabled
   AND confirmed, so with step 1 done cortex is not the last analysis connector and no
   confirmation is asked. An enabled but unconfirmed fixture tile shows as "partial" and does not
   count.
3. Set the `integrations.cortex.analyzers` roles to `yara=Fixture_Yara_1_0`,
   `file_info=Fixture_FileInfo_1_0`, `sandbox=Fixture_Sandbox_1_0`, `header=Fixture_Header_1_0`.

To go back: before re-enabling Cortex, restore the Cortex role names in
`integrations.cortex.analyzers` (saving that section on the Cortex card needs its required `url`
filled).

Expect: report rows only from `fixture_engine` (all named `Fixture_*`), verdicts by marker, no
call to Cortex, and jobs that complete instantly. This removes the need for Cortex's analyzers,
not yet the container: `deployment/docker-compose.yml` still lists `cortex` in `suspicious`'s
`depends_on` (`service_started`), so leaving it out needs an adapted dev compose file.

## ai_model

The mail AI classifier. It is off by default (`enabled_by_default=False`).

- **Provides** `analysis`, as a partial engine (`general_purpose = False`): its catalogue holds one
  analyzer, the AI role's name, for the `mail_archive` data type only, and its jobs are deferred
  (see [Deferred jobs](#deferred-jobs)). A mail case's archive is dispatched to the engines;
  `run_engine_job` calls `run`, which posts the mail text to the model server's `/v2` API
  (`http://ai_inference:8090` on `suspicious_net`, bearer token `AI_INFERENCE_TOKEN`), and
  `on_result` stores the answer as one `AiAssessment` per case plus the case's AI result, score,
  confidence and category. No archive, an unreadable one, a server refusal or an answer without a
  model version closes the row as `Failure` and leaves the AI missing. Disabling it needs no
  `force`. Its log lines use the `connectors.contrib.ai_model` logger.
- **Events:** `case_finalised` (the only event it subscribes to; it also has a daily `label-sync`
  schedule). The hook only queues `connectors.tasks.run_campaign_detection`, which
  runs campaign detection outside the connector's circuit breaker and sends `campaign_updated` (the
  TheHive campaign alert) when a case creates or joins a campaign.
- **Config** (`integrations.ai_model`): `url` (default `http://ai_inference:8090`), `token`
  (secret, required), `timeout_seconds` (default 20). Label sync from a review mailbox:
  `imap_host` (empty disables the sync), `imap_port` (993), `imap_user`, `imap_password` (secret),
  `imap_use_ssl` (true), `imap_folders` (comma-separated, default the known review folders; the
  digit prefix of a folder name gives the class). Scheduled retrain: `retrain_enabled` (false) and
  `retrain_interval_days` (30). Details: [`ai_model` app](ai_model.md).
- **Health check:** `/v2/health/ready`, then the token against `/v2/models/ai_mail`; it also reports
  when the `chromadb` cleanup connector watches another collection than `suspicious_mails`.

Without it, a mail case has no AI vote (`results_ai` is set to `Inconclusive`) and no campaign
detection. Scoring then finalises most mails that the analyzer count does not make `Dangerous` as
`Inconclusive` (rule `analysis-incomplete`) instead of `Safe` or `Suspicious`, and the submitter's
notification mail, the TheHive challenge text and the dashboards show that verdict. Upgrade step:
enable `ai_model` (and set its `url` and `token`) as part of the upgrade.
`python manage.py ai_model_campaign_replay <campaign_ref>` replays a campaign the Cortex AI path built
through its detection. While a model version is the shadow, `case_finalised` also queues a campaign
dry run for it, and the `/api/ai-model/` endpoints (Admin and CISO read, Admin write) manage shadow,
promotion and rollback. Setup, failures, the replay command and the runbook:
[AI / ML Analyzers](../analyzers.md).

## ocsf

While enabled, `GET /api/cases/<case_id>/report.ocsf.json` returns one case as an
[OCSF 1.9.0 Detection Finding](https://schema.ocsf.io/1.9.0/classes/detection_finding) (class 2004).
Off by default, no config, subscribes to no event and sends nothing on its own.

Whoever can open the case can fetch it. The verdict text, indicators and AI model follow the Markdown
report's rules. A mail case also carries the subject, sender, recipients and Message-ID; all but the
Message-ID are already visible to them in the mail preview.
404 while the connector is disabled or for a case the caller cannot open; 409 for a case that is not
finalised.

| OCSF | Source |
|---|---|
| `severity_id` | Safe or allow-listed 1, Suspicious 3, Dangerous 4, anything else 0 |
| `confidence_score` | the case's final confidence |
| `risk_score` | final score x 10; mail and file cases only |
| `activity_id` | 1 Create, or 2 Update when the verdict differs from the first one recorded |
| `evidences[].email` | subject, sender, recipients, Message-ID (mail cases) |
| `observables` | the report's indicators, and the sender address |
| `related_analytics` | the AI model, while `ai_model` is enabled |
| `unmapped` | Suspicious case id and verdict |

Not included: campaign matches, the AI narration and YARA rule names.

## case_assistant

Answers an analyst's question about one case (`POST /api/investigations/<case_id>/ask/`,
`{"question": "..."}`, answered with `answer`, `provider` and `model`). Off by default, subscribes
to no event. Suspicious does not store or log the question or answer (the model server may).

**The case's text, the mail body included, is sent to the configured address**, with the detected campaign's
title, size and verdict counts when the case is in one. Point it at a model
server you trust with reported mails. Config (`integrations.case_assistant`): `provider` (`ollama`,
the default, or `openai_compatible`; the `openai`, `anthropic` and `gemini` provider names are refused,
but the OpenAI-compatible URL may point anywhere, hosted services included), `ollama_url` (default
`http://localhost:11434`), `ollama_model`, `openai_compatible_base_url` (with its version prefix, no
default), `openai_compatible_api_key` (secret, optional) and `openai_compatible_model`.
The default model is `qwen3.5:4b`. The model is told when the analysis failed or is incomplete, and that what a mail
claims is not a fact; it can still get this wrong, so check an answer that reassures you.
With Ollama, thinking is turned off; for a thinking model behind an OpenAI-compatible server, turn it off on that server.

The caller must be an investigator with the analyst view of the case (a CISO: in scope and not their
own submission). The question is 1 to 1000 characters, at most 10 per minute per user. A user has one
pending question at a time (429 for a second one). Errors are
`{"detail": ...}`: 409 when the connector is disabled, 502 when the model does not answer (the log
holds the error type only). Each question sent writes a `CASE_QUESTION` audit line (user, case,
outcome, client IP) to `cert_downloads.log`, never its text.

**Comparing models or prompt changes.** `python manage.py case_assistant_eval` asks 28 fixed
questions about synthetic mails (hidden instructions and non-English mail included) and scores the
answers by keyword. It uses the connector's settings; `--model`, `--provider` and `--url` override
them, `--out results.json` saves a run and `--baseline results.json` lists what changed since. Read
the failing answers: a keyword can reject a correct answer or accept a wrong one.

## case_search

Optional Elasticsearch-backed substring search for the investigations page.
Cases are indexed (description, subject, sender, file name, observables) and
the search box asks Elasticsearch for matching case ids, then the normal
scoped queryset filters by those ids.

Config in `settings.json`: `integrations.case_search.url`,
`integrations.case_search.index`, `integrations.case_search.timeout_seconds`,
and optionally `integrations.case_search.username` / `password`. Blank
credentials with the default URL use the in-stack `suspicious_app` account
(`ES_SUSPICIOUS_USER` / `ES_SUSPICIOUS_PASSWORD`); a custom URL never receives
those internal credentials.

Cortex logs in to Elasticsearch as `cortex_app` through `-Dsearch.user` /
`-Dsearch.password` in `JAVA_OPTS`. If an operator-owned Cortex
`application.conf` already sets `search.user` / `search.password`, that file
wins over the `JAVA_OPTS` values.

Enable: first enable `case_search` (Settings UI, or `PATCH /api/connectors/case_search/`
with body `{"enabled": true}`; admin/CERT only, `enabled` must be a boolean), then
run `python manage.py reindex_cases`. Events for a disabled connector are dropped
and unrecoverable, so a case created between a reindex and enabling would never be
indexed. If you reindexed first, re-run `reindex_cases --since <date of the first run>`.

Deliveries that exhausted their retries can be re-emitted with
`python manage.py redeliver_connector case_search [--since 2d] [--dry-run]`
(re-emits `case_finalised` for cases whose latest delivery failed or was skipped).

Only queries of 3 to 20 characters use Elasticsearch (ngram limits); shorter
or longer queries use the ORM search. Any Elasticsearch error or timeout logs
a warning and falls back to the ORM search.

The live test (`connectors.contrib.case_search.tests.test_live_es`) runs only
when `ES_TEST_URL` is set. Elasticsearch now requires authentication, so also
set `ES_TEST_USER` and `ES_TEST_PASSWORD` (a user allowed to manage
`suspicious-*` indices, e.g. `suspicious_app`).

## elastic_siem

Indexes one ECS document per case (`_id` = case id) into an operator-supplied
Elasticsearch for Elastic Security. Subscribes to `case_finalised` and
`case_modified`; only cases at or above `min_verdict` (default `Suspicious`) are
sent, and a case downgraded below it only updates an existing document. Config
(`integrations.elastic_siem`): `url`, `api_key` (secret, the base64 `encoded`
value), `index` (default `logs-suspicious.case`), `min_verdict`, `verify_tls`,
`timeout_seconds`, `create_index`, `ui_base_url`. Backfill with
`python manage.py reindex_siem [--since YYYY-MM-DD] [--min-verdict V] [--dry-run]`.
Off by default. Full description:
[connectors README](https://github.com/thalesgroup-cert/suspicious/blob/main/Suspicious/Suspicious/connectors/README.md#elastic_siem).

## xsoar

Opens one Cortex XSOAR incident per finalised case at or above `min_verdict`
(default `Suspicious`), recorded in `ConnectorLink` so a replay opens nothing.
Subscribes to `case_finalised`. Cases whose `external_ref` starts with
`skip_ref_prefix` (default `xsoar:`) came from an XSOAR playbook and are not
pushed back. Config (`integrations.xsoar`): `url`, `api_key` (secret),
`api_key_id` (XSOAR 8 only), `incident_type`, `min_verdict`,
`create_investigation`, `skip_ref_prefix`, `verify_tls`, `timeout_seconds`,
`ui_base_url`. Off by default. Full description:
[connectors README](https://github.com/thalesgroup-cert/suspicious/blob/main/Suspicious/Suspicious/connectors/README.md#xsoar).
