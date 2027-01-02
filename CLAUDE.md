# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What is Suspicious?

Suspicious is an AI-powered phishing and threat-analysis platform built by Thales Group CERT. It automatically inspects, classifies, and reports suspicious emails, files, URLs, IPs, and file hashes. Analysis combines static YARA rules, an ML email classifier (AIMailAnalyzer), sandboxing, metadata inspection, and integrations with Cortex, TheHive, MISP, Elasticsearch, and LDAP.

## Commands

### Deployment (from `deployment/`)

```bash
make init               # First-time setup: network, TLS certs, config dirs
make up                 # Start all services
make build              # Rebuild Docker images
make deploy             # Zero-downtime rolling update (pull → migrate → restart)
make migrate            # Run Django DB migrations
make createsuperuser    # Create Django admin user
make collectstatic      # Collect Django static files
make logs [s=<svc>]     # Follow logs (all services or specific)
make status             # Show container health
make shell              # Bash into the web container
make db-shell           # Open MariaDB shell
make backup-db          # Backup MariaDB
make restore-db f=<file>
make db-auth-migrate    # One-time upgrade of an existing stack to authenticated Redis/ES/Chroma (make deploy blocks until run)
make db-auth-check      # Verify Redis/Elasticsearch/Chroma enforce authentication
```

### Frontend (`suspicious-ui/`)

```bash
pnpm install
pnpm dev          # Vite dev server on port 5173
pnpm build        # Production build
pnpm lint         # ESLint check
pnpm lint:fix     # ESLint auto-fix
pnpm test         # Vitest unit tests
pnpm test:ui      # Interactive test UI
pnpm test:e2e     # Playwright end-to-end tests
```

### Backend (`Suspicious/`)

```bash
python manage.py migrate
python manage.py test
python manage.py createsuperuser
```

## Architecture

### Services (Docker Compose)

| Service | Role |
|---|---|
| `suspicious` | Django REST API (Gunicorn, port 9020) |
| `suspicious_celery` | Celery worker (background jobs, cortex sync, case finalisation) |
| `suspicious_celery_beat` | Celery beat scheduler — a separate container from the worker; without it, no periodic task (email polling, stale-job cleanup, connector sync, etc.) ever fires |
| `suspicious_ui` | React/Vite frontend (Nginx, port 9021) |
| `db_suspicious` | MariaDB 11.4 (primary read/write; opt-in replica via R6 router) |
| `redis_broker` / `redis_cache` | Valkey 9 — Celery broker + Django cache (per-case lock, webhook jobId dedup) |
| `elasticsearch` | Search and indexing |
| `rustfs` | S3-compatible object storage (artifacts/attachments, AI datasets and model bundles). Provider is selectable (`storage.provider`: `s3` or `gcs`) |
| `cortex` | Analyzer execution engine (YARA, sandbox, metadata); reports back via a bearer-secret webhook |
| `docker_policy_cortex` / `docker_proxy_cortex` | Cortex's only route to the Docker daemon: the policy service (`deployment/docker/docker-policy-proxy/`, `DOCKER_POLICY_MODE` log or enforce) reads container create and image pull bodies and refuses privileged containers, binds outside the job directory and images not in the analyzer catalogs; it sits in front of the socket proxy on its own internal network |
| `chromadb` | Vector DB for semantic similarity search |
| `mail_renderer` | Isolated headless Chromium (`mail-renderer/`) that draws the mail preview PNG from sanitised HTML; internal network shared only with Django and Celery, no route out |
| `ai_inference` | AIMailAnalyzer model server (FastAPI, profile `ai`). Reachable as `http://ai_inference:8090` on `suspicious_net`, no host port; also on the `storage` network, to fetch training datasets and bundles from RustFS through presigned URLs (`AI_BUNDLE_HOSTS`). Holds the vectorizer + classifier weights; the `ai_model` connector calls its token-protected `/v2` API (`AI_INFERENCE_TOKEN`). Profile `ai` in `COMPOSE_PROFILES`, like `cortex`, `search` and `chromadb`; do not pass `--profile`, it replaces the list |
| `email_feeder` | IMAP poller that auto-ingests emails (runs as non-root `feeder` UID) |
| `vault` | Secrets store — connector credentials and other runtime secrets |
| `traefik` | Reverse proxy with TLS termination |
| `tempo` / `grafana` (optional) | OpenTelemetry trace store + dashboards; enable via `observability.opentelemetry.enabled` in `settings.json` and start the stack manually under `deployment/docker/monitoring/` (Grafana port 3000) |

### Request / Analysis Flow

1. User submits email/file/URL/IP/hash via web UI, API, or the email feeder's IMAP polling.
2. Django creates a `Case`, then starts analyzers via `connectors.engines.dispatch` on every enabled `analysis` connector (Cortex is the first engine) — each start writes a `CaseAnalyzerJob` ledger row (`case_id ↔ cortex_job_id` mapping) and, for analyzers that produce a report, an `AnalyzerReport`, atomically (a deferred job such as the mail AI has no report). A disabled engine starts nothing; its started jobs still finish.
3. Cortex runs analyzers asynchronously (YARA rules, sandboxing, metadata, FileInfo) and POSTs to `/api/cortex/webhook/` (forwards to the generic `/api/connectors/<name>/webhook/`; bearer secret, jobId-deduped) when each job finishes. A mail's AI verdict does not come from Cortex: the mail archive is dispatched to the engines and the `ai_model` connector (an `analysis` engine for the `mail_archive` data type only) starts a deferred job: a report-less `CaseAnalyzerJob` row (`ai_model-` id) that `connectors.tasks.run_engine_job` runs in a worker, calling the `ai_inference` server; the connector's `on_result` stores an `AiAssessment` and the case's AI fields. `provider-` ids are historic (the retired `mail_ai` provider slot; its one-release forwarder task is removed, so such a row still pending closes through `fail_stale_jobs`). Without the connector the mail gets `results_ai = Inconclusive` and no AI vote, so most mails not made `Dangerous` by the analyzer count finalise as `Inconclusive` (rule `analysis-incomplete`): enable `ai_model` on upgrade.
4. `engines.handle_webhook` lets the engine authenticate the call, looks up the case via a single indexed read on `CaseAnalyzerJob`, then enqueues `tasp.tasks.reconcile_case(case_id)` on Celery; the task takes a per-case Redis lock and calls `reconcile_case_core` (`cortex_job/cortex_utils/reconciliation.py`), the single entrypoint that syncs the ledger (each row fetched from its engine via `engines.refresh`) and advances the case's lifecycle state machine.
5. Once `reconcile_case_core` aggregates the final score (Safe / Inconclusive / Suspicious / Dangerous) and the case reaches its terminal state, it emits a `case_finalised` event via `connectors.dispatch.emit`. Every connector subscribed to that event (MISP, SMTP-notify, `ai_narration`, `ai_model`, among others) fires independently; `ai_model`'s hook queues campaign detection (`connectors.tasks.run_campaign_detection`). TheHive does not subscribe: its alerts come from the challenge flow, the push button, and campaign detection (`campaign_updated`). Dashboard KPIs are updated too; see the `connectors` app row below.
6. Celery beat runs `update_ongoing_cases` every 300s as a webhook-delivery fallback, and `fail_stale_jobs` every 600s to auto-fail any `CaseAnalyzerJob` row pending beyond its engine's `stale_job_timeout_seconds` (2h default).

### Django Apps (`Suspicious/Suspicious/`)

| App | Responsibility |
|---|---|
| `api` | REST endpoints and permissions |
| `case_handler` | Case CRUD and lifecycle |
| `email_process` | Email parsing and submission |
| `cortex_job` | Cortex job orchestration (cortex4py). Defines `Analyzer`, `AnalyzerReport`, and the `CaseAnalyzerJob` junction ledger that powers the webhook lookup |
| `score_process` | Risk scoring; rule-based verdict explanation (`scoring/explanation/`) and the deterministic narration safety-lock + prompt builder (`scoring/narration/`) that `ai_narration` calls |
| `workflows` | Analysis workflows: a graph of checks that runs on a finalised mail case in compare mode, beside today's verdict (`workflows.mode.mail`, off by default), and `workflow_compare` to measure it. Writes only the `workflows_*` tables. See [Workflows](docs/components/backend/workflows.md) |
| `ai_model` | AI classifier lifecycle: label ledger, model registry (`ModelVersion`, `ModelEvent`), retrain orchestration, shadow and promotion, server sync, `/api/ai-model/` backend. Works with the `ai_model` connector |
| `common` | Shared infrastructure: object-store providers (`common/storage`, S3 and GCS), locks, HTTP client |
| `connectors` | Connector framework: registry, dispatch, delivery ledger, circuit breaker, contrib connectors for TheHive/MISP/Watcher/SMTP-notify/ChromaDB/`ai_narration`/`ai_model` (the mail AI classifier and campaign detection). See [Connectors](docs/components/backend/connectors.md) |
| `domain_process` / `url_process` / `ip_process` / `hash_process` / `file_process` | Per-observable analysis |
| `dashboard` | KPI metrics |
| `mail_feeder` | Outbound SMTP notification templates |
| `settings` | DB-backed config (blacklists, whitelists, campaign settings) |
| `tasp` | Celery beat schedule + task wrappers (`fetch_emails`, `sync_cortex`, `update_ongoing_cases`, `reconcile_case`, `fail_stale_jobs`, `sync_user_profiles`, `delete_old_reports`, `delete_old_uploads`, `materialise_dashboard_snapshots`); per-connector sync (e.g. Watcher) is scheduled separately by `connectors/apps.py` as `connectors.tasks.run_connector_sync`, not a `tasp` task |
| `profiles` | User profile management |

### Frontend (`suspicious-ui/`)

React 19 + TypeScript, Vite, Material-UI (MUI v9), React Router v8, TanStack Query v5, Zustand, React Hook Form + Zod. Test stack: Vitest + jsdom + @testing-library, Playwright for end-to-end. Pages: Submit, Submissions/Investigations, Campaigns, Dashboard, Settings, Profile, About (`app/router.tsx` is the source of truth for the current route list — an "Alerts" page existed early in the repo's history but was orphaned/unwired and removed as dead code; don't resurrect it from an old doc). API calls are proxied from Vite dev server to the Django backend.

### Email Feeder (`email-feeder/`)

Standalone Python service using Pydantic v2. Polls IMAP/IMAPS mailboxes, extracts attachments, creates cases via Django REST API, uploads artifacts to MinIO, sends acknowledgment emails via SMTP. Configured via `email-feeder/config.json`.

### AI / ML (`Analyzers/AIMailAnalyzer/`)

Sentence Transformers model (`paraphrase-multilingual-mpnet-base-v2`) for embeddings. Custom ResNetMLP binary classifier for phishing detection. Vector store is ChromaDB for similarity search against prior cases.

**Inference path.** With the `ai_model` connector enabled (`connectors/contrib/ai_model/`, off by default), the mail's AI verdict is an `ai_model` engine job (deferred, `run_engine_job`): the Celery worker reads the mail text (object store first, then the archive) and POSTs it to the persistent `inference_server/` at `http://ai_inference:8090/v2/models/ai_mail/classify` with the bearer token `AI_INFERENCE_TOKEN`. The server keeps the vectorizer and the `models/` (`personal`) weights resident and hot-reloads them when the retrain pipeline overwrites them; `/v2` classifies with the registry's active version (version 0 is the `personal` weights) and, while an admin shadows a candidate, scores it too in the same call (`versions: ["active", "shadow"]`; promotion and rollback via `/api/ai-model/`, see `docs/components/analyzers.md`). The answer becomes one `AiAssessment` per case plus the case's AI fields. There is no Cortex AI analyzer any more; historical Cortex AI reports on old cases are still parsed and kept out of the weighted blend, and keep `integrations.cortex.analyzers.ai` in `settings.json`: it names the AI vote's `Analyzer` row (default `AI_Mail_Analyzer` when absent). Campaign detection runs from the connector on `case_finalised` and writes to the ChromaDB collection `suspicious_mails` (set `integrations.chromadb.collection_name` to match, or the cleanup misses it); `python manage.py ai_model_campaign_replay <campaign_ref>` replays a Cortex-built campaign through it. If AI verdicts are missing, check the connector's deliveries (`GET /api/connectors/ai_model/deliveries/`) and `docker compose --profile ai exec ai_inference curl -s http://127.0.0.1:8090/health` (it names the missing vectorizer/model file). Operator setup guide: `docs/getting-started/ai-inference.md`. Details and a troubleshooting table: `docs/components/analyzers.md`. Tests: `cd Analyzers/AIMailAnalyzer && python -m pytest tests`.

## Key Configuration Files

| File | Purpose |
|---|---|
| `deployment/.env` | Docker Compose environment: ports, image versions, DB and MinIO credentials, domain |
| `Suspicious/settings.json` | Main runtime config: Django secret key, DB, MinIO, Cortex, ChromaDB, TheHive, MISP, LDAP/OIDC, SMTP, branding |
| `email-feeder/config.json` | IMAP connectors, MinIO endpoint, SMTP, polling interval |
| `deployment/Makefile` | All operational tasks |

## Full E2E Dev Deployment — `/deploy-full-e2e`

Trigger phrases: "deploy full e2e", "redo the full deploy", "stand up the full stack", `/deploy-full-e2e`. Read `docs/getting-started/dev-full-e2e.md` and follow it step by step; every step there encodes a gotcha (git-ignored config files, the keytool gap, log directory ownership, recreating containers after a config edit).

## Conventions

- Commit messages follow **Conventional Commits** (`feat:`, `fix:`, `chore:`, etc.) — see `CONTRIBUTING.md`.
- Detailed configuration options are documented in `CONFIG.md`.
- Each Django app has its own `README` describing its models and endpoints.
