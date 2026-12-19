# 🔌 Connectors — plugin framework

`connectors` is the framework every integration between Suspicious and an external
system (TheHive, MISP, a Watcher domain list, an LLM narration provider, the AI
model server, ...) is
built on: a `Connector` base class, a discovery `registry`, an event `dispatch`,
and a delivery pipeline with retries, a circuit breaker, and an audit ledger.

If you're writing a *new* connector, start with
[`docs/connectors.md`](../../../docs/connectors.md) — that's the author-facing guide
(manifest rules, hook contract, packaging). This README documents the framework
itself: what it's made of, how a case event actually reaches a connector, and
what the built-in connectors are.

---

## 📦 Overview

Two ways a connector runs:

- **Event-driven.** Four events exist: `case_created` (`connectors.signals`, on
  `post_save(Case)`), `case_finalised` (`reconcile_case_core` at the terminal state),
  `case_modified` (an analyst changed a verdict, `api/views/investigations.py`) and
  `campaign_updated` (`connectors.tasks.run_campaign_detection`, with `campaign_id`).
  The emitter calls `connectors.dispatch.emit(event_name, case)`, which fans the event out —
  via Celery, after the triggering transaction commits — to every *enabled*
  connector subscribed to that event.
- **Scheduled.** A connector declares a `Schedule` in its manifest (e.g. Watcher's
  domain-list sync every 300s); `ConnectorsConfig.ready()` registers one Celery
  beat entry per schedule, calling `connector.sync()` on that cadence regardless
  of case activity.

Either path always goes through `connectors.delivery.deliver_now`/`run_sync_now`,
which wraps the actual connector call with a circuit breaker
(`common.http_client.get_breaker`) and records one `ConnectorDelivery` row per
attempt — success, failure, or breaker-skipped — retrying failures up to
`MAX_ATTEMPTS` (3) with exponential backoff. **A connector's own hook code never
writes to the ledger itself** — that bookkeeping is centralized here so every
connector gets it for free and consistently.

---

## 🧩 Directory structure

```
connectors/
├── base.py         # Connector, ConnectorManifest, ConfigField, Schedule,
│                    # HealthStatus, CaseEvent, CatalogEntry, StartResult, FetchResult — the public contract
├── providers.py     # ProviderUnavailable (the error a connector raises when its service cannot answer)
├── engines.py       # analysis engines: dispatch, refresh, webhook, catalogue sync
├── registry.py      # discovery (built-ins + "suspicious.connectors" entry points)
├── dispatch.py       # emit(event_name, case) — fan-out to enabled subscribers
├── events.py        # build_case_event(...) — Case -> CaseEvent snapshot
├── delivery.py       # deliver_now / run_sync_now — breaker + ledger + retry logic
├── tasks.py          # deliver_event / run_connector_sync / run_engine_job Celery tasks
├── models.py         # ConnectorState, ConnectorDelivery
├── signals.py        # post_save(Case) -> emit("case_created", ...)
├── bootstrap.py       # seeds settings.json connector secrets into Vault at boot
├── apps.py           # registers beat schedules from every manifest's Schedule
└── contrib/          # built-in connectors (one directory per connector)
    ├── misp/
    ├── thehive/
    ├── watcher/
    ├── smtp_notify/
    ├── chromadb/
    ├── ai_narration/
    ├── case_search/   # Elasticsearch index behind the investigations search box
    ├── elastic_siem/  # ECS documents for Elastic Security
    ├── xsoar/         # Cortex XSOAR incidents
    ├── ai_model/      # mail AI engine (analysis, mail_archive only), campaign detection, label sync
    └── template/      # scaffold to copy when writing a new one (not in BUILTIN_CONNECTOR_PATHS)
```

---

## 🧱 The contract (`base.py`)

- **`ConnectorManifest`** — `name` (validated slug), `version`, `category`,
  `description`, `config_schema` (tuple of `ConfigField`), `events` (subset of
  `EVENT_CASE_CREATED` / `EVENT_CASE_FINALISED` / `EVENT_CASE_MODIFIED` / `EVENT_CAMPAIGN_UPDATED`), `schedules` (tuple of
  `Schedule`), `enabled_by_default`, `provides` (`analysis` for an analysis engine, or
  empty). `.validate()` runs at registration time —
  a connector with an invalid manifest fails to register, it does not take the
  app down.
- **`ConfigField`** — one config key (dotted keys like `instances.primary.api_key`
  describe nesting); `type="secret"` fields get their leaf registered into
  `settings.SECRET_FIELDS` automatically, so they're Vault-overlaid the same way
  every other secret in the app is.
- **`CaseEvent`** — the frozen, versioned (`schema_version`) snapshot a hook
  receives: `event`, `case_id`, `status`, `results`, `final_score`, `confidence`,
  `reporter_email`, `created_at`, and `campaign_id` (set on `campaign_updated`). A connector needing more than this must
  re-fetch the `Case` by id itself — the payload is deliberately thin so it
  round-trips through Celery/JSON cleanly.
- **`Connector`** (ABC) — subclasses set a class-level `manifest` and implement
  `health_check()` (must never raise) plus whichever of `on_case_created`,
  `on_case_finalised`, `on_case_modified`, `on_campaign_updated`, `sync` their manifest
  actually subscribes to or schedules. An analysis engine (`provides="analysis"`) also
  implements `catalog` and `start`, plus `fetch` (and optionally `webhook`) for jobs it runs
  remotely; a deferred engine (`StartResult.deferred`) implements `run`, `on_started` and
  `on_result` instead of `fetch`, and
  `connectors.tasks.run_engine_job` runs its jobs. `general_purpose = False` marks a partial
  engine (`ai_model`). See [Connectors](../../../docs/components/backend/connectors.md).
  The `mail_ai` provider slot (`analyze`, `ProviderResult`) is removed, and so is its one-release
  forwarder task `run_provider_analysis`.

---

## 🔎 Registry, dispatch, delivery

- **`registry.discover()`** (called once, from `ConnectorsConfig.ready()`) loads
  every path in `connectors.contrib.BUILTIN_CONNECTOR_PATHS`, then anything
  registered under the `suspicious.connectors` Python entry-point group (how a
  third-party package plugs in). A connector that fails to import or fails
  `.validate()` is recorded in `registry.errors` and skipped — never a hard
  startup failure.
- **`dispatch.emit(event_name, case)`** looks up `registry.subscribers(event_name)`,
  filters to connectors with `ConnectorState.enabled=True`, and enqueues one
  `connectors.tasks.deliver_event` Celery task per subscriber — deliberately
  inside `transaction.on_commit(...)`, so a connector never observes
  not-yet-committed case state. Never raises into the calling pipeline.
- **`delivery.deliver_now(connector_name, event_name, payload, attempt)`** does
  the actual work: instantiate the connector (config pulled fresh from
  `settings.config.get_section("integrations.<name>")`), call the hook inside
  `breaker.calling()`, and record a `ConnectorDelivery` row. A
  `pybreaker.CircuitBreakerError` records `STATUS_SKIPPED`; any other exception
  records `STATUS_FAILED` and — below `MAX_ATTEMPTS` — raises
  `RetryableDeliveryError`, which `tasks.deliver_event` turns into a Celery retry
  with `30 * 2**attempt` backoff.
- **`DeliverLater`**: a hook raises it when its input does not exist yet (for example
  the reporter's `MailInfo`, written just after the case). It is not a failure: no
  ledger row, no circuit-breaker hit, and it does not use an attempt. The task
  reschedules itself after `countdown` seconds (default 5), up to `MAX_DEFERRALS`
  (12, about a minute); after that it counts as an ordinary failure.
- **`ConnectorState`** (one row per connector, admin-managed) is what
  `enabled=True/False` actually is — seeded from `manifest.enabled_by_default` on
  first read (`delivery.get_state`), overridable per-deployment without a code
  change.

---

## 🏗️ Built-in connectors (`contrib/`)

| Connector | Category | Trigger | Default | Notes |
|---|---|---|---|---|
| `thehive` | Incident Response | `campaign_updated` | off | Creates/updates the TheHive alert of a detected phishing campaign (see below). Alerts for challenged cases and IOC cases come from the challenge flow and the push button, not from this subscription |
| `misp` | Threat Intelligence | `case_finalised` | off | Pushes an MISP event |
| `smtp_notify` | Notifications | `case_created`, `case_finalised`, `case_modified` | **on** | Emails the reporter: acknowledgement on creation, review mail when an analyst changes the verdict, final result on completion. A failed send raises and the framework retries it. Challenge-workflow notifications are separate and wired directly (`tasp/services/challenge.py`), not through this connector |
| `chromadb` | Maintenance | scheduled (daily) | **on** | Vector-store cleanup, not case-event-driven |
| `elastic_siem` | SIEM | `case_finalised`, `case_modified` | off | Indexes one ECS document per case (verdict, score, mail subject/sender, IOCs) into an operator-supplied Elasticsearch; see `elastic_siem` below |
| `xsoar` | SOAR | `case_finalised` | off | Opens one Cortex XSOAR incident per finalised case at or above `min_verdict`; see `xsoar` below |
| `case_search` | Search | `case_created`, `case_modified`, `case_finalised` | off | Keeps the `suspicious-cases` Elasticsearch index current for the investigations search box. Run `manage.py reindex_cases` before enabling; see [backend/connectors](../../../docs/components/backend/connectors.md) |
| `ai_model` | AI | `case_finalised`; scheduled `label-sync` (daily) | off | Provides `analysis` for `mail_archive` only (the mail AI verdict, from the `ai_inference` server, as a deferred engine job), detects campaigns on `case_finalised`, syncs analyst labels from an IMAP review mailbox. See [`ai_model/README.md`](../ai_model/README.md) |
| `watcher` | Threat Intelligence | scheduled (every 300s) | off | Reconciles the allow/deny domain lists against the Watcher service — moved here from `tasp`; see `tasp/README.md` |
| `ai_narration` | AI | `case_finalised`, `case_reassessed` | off | See below — the one connector with an extra, hardcoded data-governance allowlist on its automatic path |
| `case_assistant` | AI | none (`POST /api/investigations/<case_id>/ask/`) | off | Answers an analyst's question about one case with Ollama or an OpenAI-compatible endpoint. The case's text, mail body included, is sent to the configured address. See [Connectors](../../../docs/components/backend/connectors.md#case_assistant) |
| `ocsf` | SIEM | none (`GET /api/cases/<case_id>/report.ocsf.json`) | off | Serves a finalised case as an OCSF 1.9.0 Detection Finding; sends nothing on its own. See [Connectors](../../../docs/components/backend/connectors.md#ocsf) |
| `template` | — | — | — | Not a real connector; copy this directory to start a new one |

### `ai_narration`'s automatic-path allowlist

Every other connector's `config_schema` is the operator's business: point
`thehive` or `misp` at whatever instance you want, no framework-level
restriction. `ai_narration` is deliberately different. It generates a
plain-language case narration via an LLM and can be configured to use a local
Ollama instance, an operator-declared OpenAI-compatible endpoint, *or* an
external vendor provider (OpenAI/Anthropic/Gemini) — but the vendors only on
its **manual** trigger (`manage.py test_ai_narration`, a human explicitly
choosing to run it against one case).

Its **automatic** `on_case_finalised` hook picks its provider with
`select_auto_provider` (`connectors/contrib/ai_narration/select.py`), which
accepts exactly two names (`AUTO_PROVIDERS`), enforced in code:

| `narration_provider` | Behaviour |
|---|---|
| unset / blank / `ollama` | Local Ollama at `ollama_url`. The default; unchanged for existing deployments |
| `openai_compatible` | `POST {openai_compatible_base_url}/chat/completions` with `openai_compatible_model`; `openai_compatible_api_key` is optional |
| anything else (`openai`, `anthropic`, `gemini`, a typo) | Raises `ValueError`; the framework records a failed `ConnectorDelivery` and retries. Never falls back to another provider |

The vendor providers are never chosen by API-key presence on this path.

**`openai_compatible` setup.** The base URL includes the version prefix
(`https://gw.internal/v1`, `https://open.bigmodel.cn/api/paas/v4`); the
connector appends `/chat/completions`. It has no default URL and no default
model, so a half-finished config is an error, not a fallback. TLS verification
stays on; for an internal CA set `REQUESTS_CA_BUNDLE` in the backend
environment. `health_check` probes `GET {base}/models` (404 counts as
reachable, 401/403 as an authentication failure).

**Data governance.** Switching to `openai_compatible` is an explicit admin act
(`narration_provider` plus a base URL that has no default) and never happens
by upgrade, API-key presence, or a partial config. Real case content, e.g. a
phishing email's own text, is sent to whatever URL you configure: the URL is
admin-only configuration at the same trust level as `ollama_url`, and setting
it declares that endpoint trusted. Pointing it at a vendor-hosted endpoint
is a deliberate decision to send case content to that vendor. See
`docs/specs/2026-10-14-ai-narration-openai-compatible-design.md` (and
`2026-09-21-ai-narration-event-wiring-design.md`) for the full reasoning.
**What the model is asked.** The prompt (`score_process/scoring/narration/prompt.py`) gives
the fixed verdict facts, the analyzer findings as a numbered list fenced as untrusted data,
and rules: plain text with no markdown, one paragraph of at most five short sentences
(about 600 characters), only facts present in the data, no interpretation of a finding
whose meaning the data does not give, "not available" for a missing result, no check
that is not in the data, and one closing sentence on what an analyst should check next.
In the findings given to the model, e-mail addresses become `[email]` and a band word that is a
whole token of an analyzer name is dropped (`Suspicious_Mail_Signals` is shown as `Mail_Signals`), so
an echoed name is not read by the lock as another band; stored analyzer names do not change.
Abuse_Finder reports (a host's abuse contact, not evidence about the mail) are left out before the
20-report cap. The mail header analyzer's SPF/DKIM/DMARC `none` is given as "no result in the mail
headers", and DomainMailSPFDMARC's `yes`/`no` and "SPF ok" category as "domain publishes (no) ...
record", so neither reads as a passed or failed check. Stored reports and scoring are unchanged.
Before the lock, the connector trims the answer and removes `**`, `__` and leading `#`,
so a model that ignores the format rule still stores clean text; nothing else is cut
except the 4,000-character cap.

**Where the narration goes.** The text is checked by the verdict lock
(`score_process/scoring/narration/verdict_lock.py`): it fails when it states
another band or a confidence far from the case's, or, for a Suspicious,
Dangerous or Inconclusive case, when it uses a reassuring phrase such as
"harmless", "benign", "is legitimate", "safe to open" or "no further action"
(a negation elsewhere in the sentence does not excuse it; "not" or "never"
right before the phrase does, and so does a "-looking" suffix). The check is English and word-based: other
languages and synonyms still pass. An empty answer counts as a failure. A
rejected text is generated once more, with a timeout cut so the hook ends
before Celery's soft time limit (540 s); with under 60 s left the retry is
skipped. A provider error is not retried by the connector; the delivery
ledger retries a failed delivery up to 3 times. A text that passes is
stored in `Case.narration` (`text` capped at 4,000 characters, `provider`,
`model`, `generated_at` and `verdict`, the `[results, final_score, rounded
final_confidence]` it was written for; a narration stored with the older
two-value key reads as stale). A text that fails is not stored, and a stored
narration of an older verdict is cleared. After a store or a clear, only
`markdown_report` is queued (`case_modified`, when it is enabled) so its
archived report is rendered again; no other connector is woken. Readers go
through `adapters.current_narration`, which hides a narration once the
case's verdict changed. The API (`narration` on both detail endpoints) gives
only `text`, `model` and `generated_at`. It is shown, labelled "AI-written
summary, checked against the verdict, not reviewed by an analyst" and as
plain text, on the investigation overview, in the submission drawer and as
the "AI summary" section of the HTML and Markdown case reports. The INFO log
line (`connectors.contrib.ai_narration`) keeps event, provider, status,
attempts, the lock's reasons and the text length, not the text. The
connector runs on `case_finalised` and on `case_reassessed` (a living-verdict
or AI-recovery rescore), so a changed verdict gets a new narration.

---

## 🧪 Testing

```bash
docker exec suspicious bash -c "cd /app/Suspicious && python manage.py test connectors"
```

Framework tests live in `connectors/tests/`; each contrib connector has its own
`connectors/tests/test_contrib_<name>*.py` files alongside the framework ones
(`test_registry.py`, `test_dispatch.py` — covers `delivery.py` too, `test_models.py`,
`test_events.py`, `test_wiring.py`, `test_status.py`).

### Phishing campaigns and TheHive

Campaign detection belongs to the `ai_model` connector: when a case is finalised,
its `case_finalised` hook queues `run_campaign_detection`, and
`connectors/contrib/ai_model/campaigns.py` looks for at least three similar dangerous mails
(ChromaDB similarity on the AI assessment's campaign embedding), groups them in a
`Campaign`, and emits `campaign_updated` (its payload carries `campaign_id`).
The `thehive` connector creates the campaign's alert in one multipart request,
then adds only what is new as mails join:

- **Files:** the original mail (first three) and the relevant attachments, as file
  observables. Empty files, tracking-pixel-sized images, duplicates (by SHA-256) and
  files above 10 MB are not uploaded; the description lists each with its reason.
- **Observables:** URLs (refanged; from both bodies, HTML and PDF attachments),
  domains, public IPs (URL hosts, `Received` chain), sender addresses, hashes,
  names, subject and message ids. The organisation's own and allow-listed domains
  are dropped.
- **Alert:** TLP/PAP amber, severity 3 (4 from ten mails) for a dangerous campaign,
  a description with the campaign facts, indicators, attachment table and case links.

A failed push shows in the delivery ledger and is retried; `redeliver_connector`
replays it.

### Redelivering lost deliveries

A delivery that exhausts its retries (3 attempts, ~100s) or is skipped by an open
circuit breaker is not retried again. Replay them once the target is back:

```bash
manage.py redeliver_connector misp --dry-run          # list affected cases
manage.py redeliver_connector misp --since 2d          # re-emit case_finalised
manage.py redeliver_connector thehive --event campaign_updated   # campaign alerts
```

Only cases whose latest ledger row is `failed`/`skipped` (and older than `--min-age`,
default 300s) are re-emitted; connectors deduplicate, so repeating it is safe.

---

### `xsoar`

Opens a Cortex XSOAR incident when a case is finalised, so a SOC that works in
XSOAR hears about cases that started in Suspicious (a user's phishing report, an
analyst's manual submission). Design: `docs/specs/2026-10-20-xsoar-connector-design.md`.
The reverse direction, a playbook submitting to Suspicious, is the pack in
`integrations/xsoar`.

- **What is sent.** One incident per case: name, severity (1 to 4 from the
  verdict), a Markdown summary (verdict, rationale, recommended action, up to 25
  observables defanged, link to the case), labels, and the full ticket as raw
  JSON. Never sent: mail bodies, headers, attachments.
- **Which cases.** At or above `min_verdict` (default `Suspicious`). Cases an
  XSOAR playbook submitted are skipped: their `external_ref` starts with
  `skip_ref_prefix` (default `xsoar:`, what the pack generates). If your
  playbooks pass their own `external_ref`, start it with that prefix or change
  the setting, otherwise each such case comes back as a second incident.
- **Once only.** `ConnectorLink` records the incident id per case, so a replayed
  `case_finalised` opens nothing. A failed push rolls back and is retried by the
  framework. A verdict an analyst changes later is not pushed.
- **Setup.** XSOAR 6: set `url` and `api_key`. XSOAR 8: also set `api_key_id`,
  and use the API FQDN as `url`. Set `incident_type` to the type your playbook
  listens on. Enable the connector and use **Test connection**: the key needs
  read access to incidents for that check, pushing needs only create.

### `elastic_siem`

Forwards cases to Elasticsearch as ECS documents so Elastic Security detection
rules, dashboards and Cases can work from them. Design:
`docs/specs/2026-10-14-elastic-siem-connector-design.md`.

- **What is sent.** One document per case, `_id` = case id, so retries and
  replays overwrite the same document: verdict, score, confidence, decisive
  rule, case status, the mail's subject / Message-ID / sender / To / CC, and IOCs
  (`url.original`, `file.name`, `file.hash.*`, `related.ip|hash|hosts`).
  Never sent: mail bodies, headers, attachment content, analyzer reports, the
  reporter's identity.
- **Which cases.** Those at or above `min_verdict` (default `Suspicious`:
  `Safe` < `Inconclusive` < `Suspicious` < `Dangerous`; `AllowListed` ranks with
  `Safe`; `Unchallenged` and `Failure` are never sent). An unknown `min_verdict`
  is a configuration error, not "send everything".
- **Analyst changes.** On `case_modified`, a case still at or above the
  threshold is re-sent; a case downgraded below it only updates an existing
  document (a 404 is ignored), so the SIEM never keeps a stale `Dangerous` and a
  downgrade never creates a document that was never sent.
- **Setup.** Set `url` and `api_key` (the base64 `encoded` value of an
  Elasticsearch API key), enable the connector, then backfill with
  `manage.py reindex_siem [--since YYYY-MM-DD] [--min-verdict V] [--dry-run]`.
  The index (default `logs-suspicious.case`) is created with ECS mappings on
  first use; set `create_index` to false if you manage index templates.
  TLS verification is on; for an internal CA set `REQUESTS_CA_BUNDLE` in the
  backend environment.
- **Seeing it in Elastic Security.** Detection rules read the index patterns in
  `securitySolution:defaultIndex` (`logs-*` among them), so the default name
  needs no Kibana change. A custom `index` must be added to that setting or to
  your rule's data view. Documents become alerts only through a detection rule,
  for example a custom query rule on
  `event.dataset : "suspicious.case" and suspicious.verdict : "Dangerous"`.
  Do not pick a name with two dashes under `logs-` (e.g. `logs-foo-bar`): it
  matches Elasticsearch's built-in `logs-*-*` data-stream template, and if the
  index does not exist yet (`create_index` false) the first write would create a
  data stream, which rejects the overwrite-by-id writes this connector uses.
- **API key privileges.** On the target index: `create_index`, `index`, `write`,
  `view_index_metadata`. Cluster: `monitor` (for the health check).
- **Data governance.** Sender, To and CC addresses, the Message-ID and the subject are
  personal data. Enabling the connector declares the target cluster trusted at
  the same level as your TheHive and MISP instances.

## 📄 License

Apache-2.0 (same as the parent project).
