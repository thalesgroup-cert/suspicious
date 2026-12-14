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
| `ai_inference` | AIMailAnalyzer model server (FastAPI, profile `ai`). Reachable as `http://ai_inference:8090` on `suspicious_net`, no host port; also on the `storage` network, to fetch training datasets and bundles from RustFS through presigned URLs (`AI_BUNDLE_HOSTS`). Holds the vectorizer + classifier weights; the `ai_model` connector calls its token-protected `/v2` API (`AI_INFERENCE_TOKEN`). `make` targets enable the profile; plain compose needs `--profile ai` |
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
| `tasp` | Celery beat schedule + task wrappers (`fetch_emails`, `sync_cortex`, `update_ongoing_cases`, `reconcile_case`, `fail_stale_jobs`, `sync_user_profiles`, `delete_old_reports`, `materialise_dashboard_snapshots`); per-connector sync (e.g. Watcher) is scheduled separately by `connectors/apps.py` as `connectors.tasks.run_connector_sync`, not a `tasp` task |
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

Trigger phrase for this section: "deploy full e2e", "redo the full deploy", "stand up the full stack", `/deploy-full-e2e`. Follow it step by step instead of re-deriving the process — every step below encodes a gotcha that cost real time to find the first time. This builds a *local, dev-only* full stack (12 services — `db_suspicious`, `redis_cache`, `redis_broker`, `rustfs`, `chromadb`, `suspicious`, `suspicious_celery`, `suspicious_celery_beat`, `suspicious_ui`, `feeder`, plus `cortex`/`elasticsearch` as automatic dependencies of `suspicious` — real Cortex, no Vault/Traefik — plain HTTP on `localhost:9020`) seeded with a fictional company ("Meridian Group") and a handful of named personas, suitable for exercising the whole submit → analyze → finalize → notify pipeline end to end.

Assumes: Docker + Compose v2 working, outbound internet, a user in the `docker` group. No JDK/keytool needed on the host — worked around below. No sudo needed.

### 1. Config files (all four are git-ignored — create fresh each time)

Base them on `docs/getting-started/examples/*.example` (already a coherent "Meridian Group" example set) and layer in:
- `deployment/.env` — copy `deployment/.env.example`, fill in the `DOMAIN_CORP`/passwords from the docs example, and set `CORTEX_PATH` to an **absolute** path (e.g. `$(pwd)/cortex` under `deployment/`) — a relative path fails Cortex's mount with "mount path must be absolute".
- `Suspicious/settings.json` — copy `docs/getting-started/examples/Suspicious-settings.example.json`. Keep `app.debug: true` (plain HTTP, no Traefik). `database.password` **must equal** `.env`'s `MYSQL_PASSWORD`. If `storage.backend` is set to `s3` (mail attachments, uploaded avatar photos), also set `storage.s3.public_endpoint` to `localhost:${MINIO_API_PORT:-35002}` — `storage.s3.endpoint` (`rustfs:9000`) is Docker-internal and unresolvable from the browser, so presigned URLs built from it 404/NXDOMAIN client-side (avatar photo silently falls back to initials, no error shown). `compose_databases.yaml`'s `rustfs` service publishes that port to the host for exactly this; see CONFIG.md § 2.6.
- `email-feeder/config.json` — copy `docs/getting-started/examples/email-feeder-config.example.json`.
- `suspicious-ui/.env` — copy `docs/getting-started/examples/suspicious-ui-env.example` verbatim.

### 2. `make init` and the keytool gap

Run `cd deployment && bash scripts/init.sh` (or `make init`). It downloads Cortex's `application.conf` + analyzer/responder catalogs (needs internet) and generates TLS certs — but will fail at the JVM truststore step if `keytool` (JDK) isn't on the host. Don't install a JDK — build the keystore in a throwaway container instead, then re-run init.sh so it sees the keystore already present and continues past it:
```bash
cd deployment/certificates
docker run --rm -v "$(pwd):/certs" eclipse-temurin:17-jre keytool \
  -importcert -noprompt -alias rootca -file /certs/rootcafile.pem \
  -keystore /certs/keystore.jks -storepass changeit -storetype JKS
cd .. && bash scripts/init.sh   # now completes: downloads Cortex catalogs too
```

### 3. Optional dev SMTP + LDAP

`deployment/docker-compose.dev-extras.yml` carries `greenmail` (SMTP :3025 / IMAP :3143, same image `email-feeder/docker-compose.e2e.yaml` uses for its e2e test) and `openldap` (`osixia/openldap`) as of this session — **opt-in only**, pass `-f docker-compose.dev-extras.yml` explicitly (it is deliberately not `docker-compose.override.yml`, which *is* auto-loaded, so a plain `make up`/`docker compose up` never starts these). If the file's gone, re-add it. Two non-obvious traps already worked around there:
- **SMTP AUTH is required.** `email.smtp.password` in `settings.json` can't be empty or greenmail disconnects the login. Use the same password as the IMAP user(s) in `GREENMAIL_OPTS`.
- **openldap seed data must NOT go through the image's own bootstrap-ldif volume.** That entrypoint chown/sed/rm's paths under `/container/service/slapd/assets/config/bootstrap/ldif/` in place, which fails ("Device or resource busy") against any bind mount at that exact path. Seed with `ldapadd` after the container is healthy instead:
  ```bash
  docker cp docker/openldap/custom/50-meridian.ldif openldap:/tmp/seed.ldif
  docker compose -f docker-compose.yml -f docker-compose.dev-extras.yml \
    exec openldap ldapadd -x -D "cn=admin,dc=meridian,dc=example" \
    -w "$LDAP_ADMIN_PASSWORD" -f /tmp/seed.ldif
  ```
  See `CONFIG.md` § 2.8 for why `profiles/profiles_utils/ldap.py`'s own search silently returns zero results against a plain-schema test directory like this one (hardcoded `Tpresent`/`TpreferredFirstName` attribute filter, not a standard schema).

### 4. Build and bring up

```bash
cd deployment
docker network create --driver bridge --subnet 172.20.0.0/16 \
  --gateway 172.20.0.1 --ip-range 172.20.0.0/24 suspicious_net   # or `make network`
bash scripts/gen-service-secrets.sh .env .env.data   # Redis/ES/Chroma passwords (make init does this too)
docker compose --env-file .env build suspicious suspicious_ui feeder mail_renderer
docker compose --env-file .env up -d db_suspicious redis_cache redis_broker rustfs chromadb chromadb_proxy
# AI verdicts need the model server (weights in Analyzers/AIMailAnalyzer/models/, git-ignored) and the ai_model connector enabled:
docker compose --env-file .env --profile ai up -d --build ai_inference
docker compose --env-file .env -f docker-compose.yml -f docker-compose.dev-extras.yml \
  up -d greenmail openldap
```
**Gotcha:** if `Suspicious/logs/` or `email-feeder/logs/` don't exist yet, Docker auto-creates them as `root:root` on first bind mount, and the container's non-root app user then can't write its log file (`PermissionError`). Fix before running anything that writes logs:
```bash
rmdir Suspicious/logs 2>/dev/null; mkdir Suspicious/logs   # now owned by your host user = uid 1000 = container's app user
```

### 5. Migrate, seed, create users

```bash
docker compose --env-file .env run --rm --no-deps suspicious python manage.py migrate --no-input
docker compose --env-file .env run --rm --no-deps suspicious python manage.py seed_config
docker compose --env-file .env run --rm --no-deps \
  -e DJANGO_SUPERUSER_USERNAME=elena.voss@meridian.example \
  -e DJANGO_SUPERUSER_PASSWORD='MeridianDev!2026' \
  -e DJANGO_SUPERUSER_EMAIL=elena.voss@meridian.example \
  suspicious python manage.py createsuperuser --noinput
```
For the rest of the "Meridian Group" cast — spread across NORAM/LATAM/APAC/EMEA to exercise the `REGION_DICT` logic, one deliberately carrying an LDAP `businessCategory: Admin` to test the reserved-RBAC-group guard in `profiles/profiles_utils/ldap.py` — pipe this into `docker compose --env-file .env exec -T suspicious python manage.py shell -c "$(cat script.py)"`:
```python
from django.contrib.auth.models import User, Group
PERSONAS = [
    ("adaeze.okafor@meridian.example", "Adaeze", "Okafor", ["CISO"]),
    ("jordan.kim@meridian.example", "Jordan", "Kim", []),        # Marketing, US / NORAM
    ("camila.reyes@meridian.example", "Camila", "Reyes", []),    # Finance, BR / LATAM
    ("haruto.sato@meridian.example", "Haruto", "Sato", []),      # Sales, JP / APAC
    ("sam.whitfield@meridian.example", "Sam", "Whitfield", []),  # IT, GB / EMEA
]
for username, first, last, groups in PERSONAS:
    user, created = User.objects.get_or_create(
        username=username,
        defaults={"email": username, "first_name": first, "last_name": last, "is_active": True},
    )
    if created:
        user.set_password("MeridianDev!2026")
        user.save()
    for gname in groups:
        g, _ = Group.objects.get_or_create(name=gname)
        user.groups.add(g)
```

```bash
docker compose --env-file .env up -d elasticsearch
bash scripts/es-security-bootstrap.sh   # creates the ES service accounts
docker compose --env-file .env up -d suspicious suspicious_celery suspicious_celery_beat suspicious_ui feeder
```
`suspicious_celery_beat` is a separate container from the worker — omitting it (as this walkthrough used to) leaves the stack running with no periodic tasks at all: no email polling, no stale-job cleanup, no connector sync. `cortex` and `elasticsearch` come up automatically as dependencies of `suspicious`. Confirm everything: `docker compose --env-file .env ps` (all healthy) and `curl --noproxy '*' http://localhost:9020/api/health/` → `{"status": "ok", "checks": {"db": true, "redis": true, "cortex": true}, ...}`.

### 6. Edited a config file after containers are already running?

**Recreate, don't just wait.** `docker compose up -d --force-recreate --no-deps suspicious suspicious_celery suspicious_celery_beat` — a plain bind-mounted-file edit (most editors write-temp + rename, replacing the inode) can leave a running container looking at the old file even though it's mounted "live". If a config change doesn't seem to take effect, this is why.

### 7. Verify

```bash
docker compose --env-file .env run --rm --no-deps suspicious python manage.py test
```
For a real pipeline smoke test: build a multipart email with a `message/rfc822` attachment (the phishing sample) using Python's `email` module, `smtplib.SMTP('127.0.0.1', 3025).send_message(...)` it to `suspicious@meridian.example`, wait ~10–20s for `email_feeder`'s IMAP poll, then check `Case.objects.all()` via `manage.py shell` — a case should appear and finalize automatically.

Optional: to run the pipeline without Cortex's analyzers, use the dev-only `fixture_engine` connector (see "Running without Cortex (dev)" in `docs/components/backend/connectors.md`). The compose file still starts the `cortex` container as a dependency of `suspicious`; never enable the fixture engine in production.

## Conventions

- Commit messages follow **Conventional Commits** (`feat:`, `fix:`, `chore:`, etc.) — see `CONTRIBUTING.md`.
- Detailed configuration options are documented in `CONFIG.md`.
- Each Django app has its own `README` describing its models and endpoints.
