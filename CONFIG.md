# Configuration Guide — Suspicious Platform

This document describes every configuration file and environment variable required to deploy and run **Suspicious**.

## Configuration Files Overview

| File | Location | Purpose |
|------|----------|---------|
| `.env` | `deployment` | Docker Compose runtime: ports, paths, credentials, versions |
| `settings.json` | `Suspicious/` | Main application: branding, behavior, integrations, mail |
| `config.json` | `email-feeder/` | Only for a feeder without the config API (standalone, Helm). Compose installs configure the feeder on **Settings > Email feeder** |

> **A new install edits none of them.** `make init` creates `.env` with random passwords, then `make up` and
> `make createsuperuser`. Without a `settings.json` (or with an empty one) the application uses
> `suspicious/defaults.json` and takes `DJANGO_SECRET_KEY`, `MYSQL_USER`, `MYSQL_PASSWORD`, `MYSQL_DATABASE`,
> `MINIO_ROOT_USER`, `MINIO_ROOT_PASSWORD` and `DOMAIN_CORP` from `.env`. A file without a `database` section
> overrides those defaults value by value; a file with one is read alone, as before. Secrets saved on the
> Settings page are encrypted with `SECRETS_MASTER_KEY` (no Vault needed): losing that key loses them.
> An existing `.env` is never rewritten.

> **Tested baseline.** The full 13-service stack was brought up end-to-end with
> the image versions in [§1.1](#11-application-versions). Four settings decide
> whether it starts and serves traffic — get these right first:
>
> | Setting | Rule |
> |---|---|
> | `settings.json` `database.password` | must equal `.env` `MYSQL_PASSWORD` (no Vault) — [§2.5](#25-database) |
> | `settings.json` `app.debug` | `true` for plain HTTP on `localhost`; `false` forces HTTPS via Traefik — [§2.1](#21-core-application) |
> | `settings.json` `app.allowed_hosts` | include `DOMAIN_CORP`, or the Traefik path returns `DisallowedHost` — [§2.1](#21-core-application) |
> | `.env` `CORTEX_PATH` | absolute path when running Cortex — [§1.7](#17-local-paths) |

---

## 1. `.env` — Deployment Environment

```bash
cp .env.example .env
```

### 1.1 Application Versions

```env
SUSPICIOUS_VERSION=latest        # `latest` tracks main; pin a tag for prod
# UI + feeder default to SUSPICIOUS_VERSION when unset; pin independently if needed.
SUSPICIOUS_UI_VERSION=
SUSPICIOUS_FEEDER_VERSION=
DB_SUSPICIOUS_VERSION=11.4
RUSTFS_VERSION=1.0.0-alpha.90
CORTEX_VERSION=4.1.0-1
ELASTICSEARCH_VERSION=8.19.27
TRAEFIK_VERSION=v3.6
CHROMADB_VERSION=1.5.9
CHROMA_PROXY_VERSION=1.29-alpine   # nginx in front of chromadb (token check)
REDIS_BROKER_VERSION=9-alpine
REDIS_CACHE_VERSION=9-alpine
```

Two more image tags are read by `compose` but not listed in `.env.example`; set
them only to pin:

| Variable | Default | Image |
|---|---|---|
| `AI_INFERENCE_VERSION` | `local` | `aimailanalyzer-inference:<tag>`, built locally by the `ai` profile |
| `SUSPICIOUS_MAIL_RENDERER_VERSION` | `SUSPICIOUS_VERSION`, else `latest` | `ghcr.io/thalesgroup-cert/suspicious-mail-renderer:<tag>` |

> This set was brought up together successfully. Only change versions when you
> know they are compatible — mismatched versions can break services.

### 1.2 Service Ports

```env
SUSPICIOUS_PORT=9020
SUSPICIOUS_UI_PORT=9021
MINIO_PORT=35000         # MinIO / RustFS console — local access only
CORTEX_PORT=9001
ELASTICSEARCH_PORT=9200  # bound to 127.0.0.1; not published externally
```

### 1.2a Optional Services

The platform (web, workers, MariaDB, Redis, RustFS, mail renderer, Vault, Traefik) always
starts. `COMPOSE_PROFILES`, a comma-separated list, adds:

| Profile | Starts | For |
|---|---|---|
| `cortex` | Cortex, Elasticsearch, the two Docker proxies | the Cortex analyzers |
| `search` | Elasticsearch | the `case_search` connector |
| `chromadb` | ChromaDB and its proxy | similar cases and campaigns |
| `ai` | `ai_inference` | the `ai_model` connector |
| `feeder` | the IMAP poller | mail ingestion |

`.env.example` ships `cortex`; an empty value starts the platform alone. `make up` and
`make deploy` stop when the line is missing. On a new database, the `cortex` and `chromadb`
connectors start disabled when their profile is not listed; a connector that already has a
saved state is never changed. Compose stops when the line is missing. Do not pass `--profile`
to `docker compose up`: it replaces the list.

Taking a profile out of the list does not stop its containers, and `make down` leaves them
running. Remove them by name, for example `docker compose --env-file .env rm -sf feeder`.

Without `cortex`, `/api/health/` reports `"cortex": false`; the status code is not affected.

### 1.3 Network Configuration

```env
DOMAIN_CORP=your.corporate.domain
NETWORK_NAME=suspicious_net
NETWORK_SUBNET=172.20.0.0/16
NETWORK_GATEWAY=172.20.0.1
NETWORK_IP_RANGE=172.20.0.0/24
```

`DOMAIN_CORP` is used by Traefik for TLS/Host routing. Adjust network settings only if you need to avoid conflicts with existing Docker networks.

### 1.4 Database Credentials

```env
MYSQL_DATABASE=db_suspicious
MYSQL_USER=suspicious
MYSQL_PASSWORD="your_db_user_password"
MYSQL_ROOT_PASSWORD="your_db_root_password"
```

> ⚠️ Must be set **before first startup**. MariaDB applies these only when it
> initialises an empty data volume. Changing them later — or reusing a volume
> created with different credentials — gives `Access denied for user
> 'suspicious'`. To reset for a fresh start (this **erases all data**):
> `docker compose rm -sf db_suspicious && docker volume rm suspicious_db_suspicious_data`.
>
> `MYSQL_PASSWORD` must match `settings.json` → `database.password` (see [§2.5](#25-database)).

### 1.5 MinIO / RustFS Credentials

```env
MINIO_ROOT_USER=minio
MINIO_ROOT_PASSWORD="your_minio_password"
```

Used by both Suspicious and Email-Feeder to store attachments, artifacts, and processed data.

### 1.6 Container Names

```env
DB_CONTAINER=db_suspicious
WEB_CONTAINER=suspicious
```

### 1.7 Local Paths

```env
ROOT_PATH=../
SUSPICIOUS_PATH=../Suspicious
SUSPICIOUS_UI_PATH=../suspicious-ui
FEEDER_PATH=../email-feeder
DOCKER_PATH=../docker
YARA_PATH=../yara-rules
MISP_PATH=../misp
CORTEX_PATH=/opt/suspicious/cortex   # ABSOLUTE when running Cortex (see note)
DOCKER_SOCK_GID=999                  # gid of /var/run/docker.sock (Cortex job runner)
CUSTOM_ANALYZERS_PATH=../Analyzers   # custom analyzers; also the AIMailAnalyzer build context
CA_PATH=./certificates
TRAEFIK_PATH=../traefik
```

> **`CORTEX_PATH` must be an absolute path when the Cortex service runs.** Cortex
> mounts analyzer job directories into sibling containers through the Docker
> socket, so the host and in-container paths must be identical. A relative value
> fails at startup with `invalid mount path: '../cortex/jobs' mount path must be
> absolute`. A relative path is fine if you do not run Cortex (core dev stack).

`MAIL_RENDERER_PATH` (default `../mail-renderer`) is the build context of the
`mail_renderer` image in `docker-compose.override.yml`; it is not in
`.env.example`. Set it only if the directory lives elsewhere.

### 1.8 Proxy Settings

```env
HTTP_PROXY=
HTTPS_PROXY=
NO_PROXY=localhost
CORTEX_NO_PROXY=localhost,127.0.0.1,cortex,elasticsearch,rustfs,chromadb,vault,suspicious
```

Leave blank unless your environment requires an outbound proxy. These values are
also passed as **build args** to `docker compose build`, so set them before
building images on a proxy-only network — otherwise the build fails with a
`uv pip install` (PyPI) or npm connection timeout.

The Django, Celery and beat containers always add the internal service names (`cortex`,
`elasticsearch`, `db_suspicious`, `rustfs`, `chromadb`, the Redis hosts, `vault`, `ai_inference`) to
their own `no_proxy`, so you only list hosts outside the stack. A service missing from that list is
sent through `HTTP_PROXY`; the `ai_model` connector test then fails with `not ready (HTTP 403)`, the
proxy's answer, not the inference server's.

`CORTEX_NO_PROXY` is the `no_proxy` list Cortex gets instead of `NO_PROXY`:
Cortex's Kubernetes client rejects `*` wildcards and will not boot. Override it
only when Cortex must reach corporate-internal hosts directly; use dot-form
(`.corp.example`), never `*`, and keep the internal service names.

### 1.9 Worker, feeder and AI variables

| Variable | Default | Effect |
|---|---|---|
| `CELERY_CONCURRENCY` | `4` | Prefork pool size of `suspicious_celery`. Keep it at 4 or more: the `ai_model` shadow seeding holds one worker for up to about 31 minutes per run, and live AI analysis, finalisation and sync tasks share the pool. |
| `CELERY_MAX_MEMORY_PER_CHILD_KB` | `1000000` | A child is recycled after the task that pushes it past this RSS (KiB). |
| `CELERY_MEM_LIMIT` | `8g` | Container memory cap; Docker restarts the worker if it exceeds it. |
| `BACKEND_URL` / `FEEDER_API_TOKEN` | `http://suspicious:9020` / empty | Feeder config authority, see [Config authority](#config-authority-shared-config-across-services). `make init`, `make up` and `make deploy` create the token. Both blank keeps the feeder on its local `config.json`. |
| `FEEDER_CA_BUNDLE` | `/etc/private/rootcafile.pem` | CA bundle the feeder uses for HTTPS calls (`REQUESTS_CA_BUNDLE`). Set it when the backend or an IMAPS server is signed by a different CA. Not in `.env.example`. |
| `AI_INFERENCE_TOKEN` | empty | Bearer token of the `ai_inference` `/v2` API. Create it by hand (`openssl rand -hex 24`): neither `make init` nor `gen-service-secrets.sh` generates it. Put the same value in `integrations.ai_model.token`. Empty makes the token-protected routes answer 503. |
| `AI_BUNDLE_HOSTS` | `rustfs:9000` | Hosts the server may use for presigned dataset and bundle URLs. |
| `AI_TRAIN_THREADS` | `2` | Threads of the training worker only. |
| `AI_SHADOW_TIMEOUT` | `8` | Seconds to wait for the shadow model's answer in a dual classify call. |
| `AI_INFERENCE_MEM_LIMIT` | `8g` | Memory limit of `ai_inference`. |
| `LOG_LEVEL` | `INFO` | Log level of `ai_inference`, the feeder and `mail_renderer`. Not in `.env.example`. The Django level is `app.log_level` in `settings.json`. |
| `SVC_PREFIX` | empty | Prefix for every `container_name` (`${SVC_PREFIX}suspicious`), so several stacks can share a host. `scripts/db-auth-migrate.sh` honours it. Not in `.env.example`. |
| `DB_SERVER_ID` | `1` | MariaDB `--server-id` of the primary. The replica uses `2`; change only when you run your own replication topology. Not in `.env.example`. |

See [AI inference](docs/getting-started/ai-inference.md) for the `AI_*` details.

---

## 2. `settings.json` — Application Configuration

Created by `make init` from `settings-sample.json` if absent.

### 2.1 Core Application

```json
"app": {
    "name": "suspicious",
    "debug": false,
    "secret_key": "CHANGE_ME",
    "allowed_hosts": ["suspicious"],
    "csrf_trusted_origins": ["https://suspicious.test"],
    "timezone": "Europe/Paris",
    "log_level": "INFO"
}
```

| Key | Description |
|-----|-------------|
| `secret_key` | Django secret key. Generate with `python3 -c "import secrets; print(secrets.token_urlsafe(64))"`. The boot-time schema check rejects placeholder/short keys; use 50+ random characters. |
| `debug` | `false` in production. **Set `true` for local development** — with `false`, Django redirects to HTTPS, so `http://localhost:9020` is unreachable without Traefik. |
| `allowed_hosts` | Hostnames Django responds to (it always adds `localhost` and `127.0.0.1`). **For the Traefik/HTTPS path, include your `DOMAIN_CORP`** or requests return `DisallowedHost`. |
| `csrf_trusted_origins` | Full origins allowed to POST (scheme + host), e.g. `http://localhost:9020` for local and `https://<DOMAIN_CORP>` for the proxy. |
| `secure_redirect_exempt` | Optional list of regular expressions (Django `SECURE_REDIRECT_EXEMPT`, matched against the path without its leading slash) served over plain HTTP although `debug` is false and HTTPS is otherwise forced. Default empty. For callers inside a trusted network that cannot use HTTPS, for example the email feeder reading `GET /api/config/feeder/` through a cluster Service: `["^api/config/"]`. Keep it as narrow as the path you need; an invalid regular expression stops startup with the key named. |
| `timezone` | Django timezone — affects timestamps and scheduled tasks |
| `log_level` | `DEBUG` / `INFO` / `WARNING` / `ERROR` |

### 2.2 Branding & UI

```json
"branding": {
    "company_name": "Test",
    "contact_email": "suspicious@test.com",
    "footer": "Your Group",
    "intranet_link": "https://intranet.local"
}
```

The images of the outgoing mails are uploaded on **Settings > Branding**, not set here (see [2.10](#210-email--notification)).

### 2.3 Features

```json
"features": {
    "dual_storage_write": false
}
```

| Key | Description |
|-----|-------------|
| `dual_storage_write` | Write artifacts to both local storage and MinIO simultaneously |

### 2.3.1 Analysis workflows

```json
"workflows": {
    "mode": {"mail": "off"},
    "retention_days": 180
}
```

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `workflows.mode.mail` | string | `off` | `off` or `compare`. In `compare`, the mail workflow also runs on each finalised mail case and records its verdict and steps in the `workflows_*` tables, next to today's verdict. It changes nothing on the case, starts no analyzer and sends nothing. Any other value counts as `off` and logs a warning. |
| `workflows.retention_days` | integer | `180` | Days a finished or failed workflow run is kept, with its steps. The beat task `workflows.tasks.delete_old_runs` deletes older ones on the first of each month at 00:30, 1,000 runs per query; a waiting or running run is never deleted. `0`, a negative number, a value that is not a whole number or a boolean keeps every run. Runs are also deleted with their case. |
| `workflows.yara.shipped_rules` | boolean | `true` | Whether the workflow check `base.yara` uses the rules shipped with Suspicious. The rules in the `rules/` folder of `YARA_PATH` are always used. See [analysis workflows](docs/components/backend/workflows.md#yara-rules-check). |

`workflows.mode.mail` and `workflows.retention_days` can also be set without a restart, as runtime config entries (Django admin) with keys `workflows.mode.mail` and `workflows.retention_days`. Saving or deleting that entry takes effect at once; the admin's bulk delete action, or a change made straight in the database, can take up to a minute. A change to `settings.json` needs a restart.

While `scoring.trusted_authserv_ids` is empty, the workflow calls no mail Safe. See [analysis workflows](docs/components/backend/workflows.md).

### 2.3.2 IOC extraction

| Key | Type | Default | Meaning |
|---|---|---|---|
| `ioc.extractor` | string | `old` | `old`, `record` or `new`. With `record`, analysis stays as with `old` and what the new extractor finds in a mail is only saved, to be judged in **Found in this mail** on the case page (`python manage.py ioc_review_stats` gives the counts); it costs up to 10 seconds of worker time a mail. With `new`, a reported mail's indicators come from the new extractor: it also reads headers, markup and attachments, undoes defanging and drops many false hashes, and it records where each value was seen. **Verdicts can change**, because what is analyzed changes: more domains and addresses (including the sender's), fewer hashes. Received server addresses are recorded, not analyzed. Links to a public IP address are analyzed. Addresses that only draw the mail (images, style files) are recorded but not analyzed, and are not listed on the case. No company address is passed on, so body addresses no longer create user accounts. Your own domains (from `branding.contact_email`, `email.smtp.username` and `email.content.global_domain`) are not analyzed unless deny-listed: check that none of them is a shared mail provider. Any other value counts as `old`. |

Run `python manage.py ioc_compare --limit 50` before switching: it runs both extractors on the newest stored mails and reports, per type, what differs and how many analyzer runs the switch would add. It changes nothing; `--values` also prints the values that differ. Before going back to a release without this feature, empty the `ioc_extract_*` tables (or run `python manage.py migrate ioc_extract zero`): their rows would otherwise block mail deletion.

The key can be set as a runtime config entry (Django admin) or in `settings.json` (`"ioc": {"extractor": "new"}`, needs a restart).

### 2.4 URL Analysis

```json
"url_analysis": {
    "enabled": true,
    "max_per_domain": 5,
    "shortener_domains": ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly"],
    "suspicious_tlds": ["zip", "mov", "xyz", "top", "click"]
}
```

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `enabled` | bool | `true` | Kill-switch for the URL analysis planner. Set `false` to disable URL planning globally without removing configuration. |
| `max_per_domain` | int | `5` | Maximum number of URLs analyzed per registered domain per case. Lowest-interestingness URLs beyond this cap are marked `SKIPPED`. |
| `shortener_domains` | list | `["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly"]` | Known URL-shortener hostnames. Matching URLs receive a +30 interestingness boost because their final destination is unknown. Overrides the built-in list when non-empty. |
| `suspicious_tlds` | list | `["zip", "mov", "xyz", "top", "click"]` | TLDs associated with phishing and abuse. URLs on these TLDs receive a +20 interestingness boost. Overrides the built-in list when non-empty. |

#### Reusing IOC results

```json
"analysis": {
    "reuse_hours": {"url": 24, "domain": 24, "ip": 24, "hash": 168}
}
```

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `analysis.reuse_hours` | object | off | Hours, per type (`url`, `domain`, `ip`, `hash`), during which a finished analysis of the same value is reused instead of started again. A type that is missing, zero, negative, not a whole number or a boolean is off; so is a value that is not an object. The values above are suggested, not the default. |

When a new case holds a URL, domain, IP or hash that another case already analysed, and the analyzer's report is a `Success` made less than that many hours ago (counted from the report's creation, so reuse never extends it), the new case gets its own finished entry on that report and no job starts. Only an engine that opts in is concerned (today Cortex, an outside lookup); engines that read local settings, such as the company domains or the Watcher brand, always run. A report saved less than a minute ago, or still holding its placeholder, is not reused yet, and a failing lookup just runs the analyzer. A failed, unfinished, deleted or older report is never reused, a re-analysis always runs, and files and mail contents are always analysed again. The case's verdict is worked out as for a new run, with the current allow and deny lists.

Trade-off: a site that turns bad inside the window is missed until the window ends or someone re-runs the analysis. The analyst sees the report's date, not a "reused" label. Two cases submitted at the same moment both run. It can also be set as a runtime config entry (Django admin) with key `analysis.reuse_hours`.

### 2.4a Analysis options on the Settings page

CERT and Admin users change these on **Settings > Analysis options**, without a file or a restart: URL grouping (`url_analysis.*`), result reuse (`analysis.reuse_hours`), derived observables, upload retention (`uploads.retention_days`), verdict re-checks and AI recovery (`scoring.recheck_*`, `scoring.ai_recovery_*`), trusted mail servers, young-domain handling, the IOC extractor, workflow comparison and retention, and the shipped YARA rules. A value saved on the page wins over `settings.json`, and a deploy keeps it. **Reset** returns to the file or shipped default. The page shows who changed each option and when.

### 2.4b Upload retention

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `uploads.retention_days` | integer | `30` | Days an uploaded file or mail is kept in the work folders, `/app/case` (web uploads and feeder mails) and `/tmp/mail_feeder_global_submission`. The beat task `tasp.tasks.delete_old_uploads` deletes older ones every night at 03:30, for good. `0`, a negative number, a boolean or a value that is not a whole number keeps everything. |

A submission is deleted whole, once nothing in it changed for that long. Cases, verdicts, analyzer reports and the object store are not touched: mails also have a copy there, which this setting does not delete. A file submitted on its own has no other copy. Redoing a case whose file was deleted is refused and its verdict stays; submitting the same file again makes it possible again.

The task runs in the Celery worker and cleans the folders that container sees. Docker Compose shares them with the web container. Elsewhere, share `/app/case` between the web and worker containers: the file analyzers and a redo read the files there.

### 2.5 Database

```json
"database": {
    "engine": "mysql",
    "host": "db_suspicious",
    "port": 3306,
    "name": "db_suspicious",
    "user": "suspicious",
    "password": "password",
    "root_password": "strongpassword",
    "options": {
        "ssl": false,
        "connection_pooling": false,
        "persistent_connections": false
    }
}
```

`host`, `name`, and `user` must match the `.env` `MYSQL_*` values. Without Vault,
`password` here **must equal** `.env` `MYSQL_PASSWORD` — the backend reads the
database password from `settings.json` at boot when `VAULT_ADDR` is unset. A
mismatch gives `Access denied for user 'suspicious'`.

### 2.6 Storage (MinIO / RustFS)

```json
"storage": {
    "backend": "local",
    "s3": {
        "endpoint": "rustfs:9000",
        "public_endpoint": "localhost:35002",
        "access_key": "MINIO_ACCESS_KEY",
        "secret_key": "MINIO_SECRET_KEY",
        "secure": false,
        "auto_create_bucket": true,
        "media_bucket": "suspicious-media",
        "web_bucket": "mail-submissions",
        "fast_metadata": false
    }
}
```

`"backend": "local"` (the default) stores files on the container filesystem and
does **not** require the RustFS service — handy for a minimal dev run. Set
`"backend": "s3"` to use object storage; then `secret_key` here must match the
RustFS credentials in `.env` (`MINIO_ROOT_PASSWORD`), and RustFS must be running.

`web_bucket` (default `mail-submissions`) is the one bucket that holds every
`.eml` / `.msg` uploaded through the web form, one key prefix per submission
(`<user>-submission-<timestamp>-<id>/`). Earlier versions created a bucket per
upload; those buckets keep working and are still read by the legacy scanner.
Do not point `web_bucket` at `feeder_bucket`: the feeder scanner expects a
`_status.json` in every prefix.

On object stores with a global bucket namespace (Google Cloud Storage), the default
name can already belong to someone else. Set `web_bucket` to a name unique to your
deployment instead of keeping `mail-submissions`.

`endpoint` is the Docker-internal host the app container uses for
put/get/bucket calls. Presigned URLs (mail-attachment links, uploaded
avatar photos) are opened directly by the browser, which can't resolve that
internal hostname — set `public_endpoint` to whatever host:port the browser
*can* reach. Omit it and it falls back to `endpoint` — existing
single-endpoint deployments are unaffected.

**Behind Traefik** (`security-headers` middleware in
`traefik/dynamic/tls.yaml` sets `Content-Security-Policy: img-src 'self'
data:`), a `public_endpoint` on a different origin than the app — a bare
`host:port` — gets silently dropped by the browser's CSP enforcement; no
console-visible network error, the `<img>` just never loads. Two ways to
avoid it:
- **Same-origin (recommended, no CSP change):** set `public_endpoint` to
  whatever origin users actually type into the address bar — `self` in CSP
  terms means the *browser's* origin, not `DOMAIN_CORP`. They're usually
  the same, but not always: a cert issued for `DOMAIN_CORP` still lets a
  browser load the app over `https://localhost` (or any other name that
  resolves to the same box) if it's been told to tolerate the mismatch,
  and CSP then evaluates against `localhost`, not `DOMAIN_CORP`. Check
  Traefik's `access.log` (the `Referer` column on any request) if unsure
  which origin is actually in play. Then set `public_secure = true` and
  route S3 GETs through Traefik under that origin — see the
  `suspicious-storage` router in `tls.yaml`, which matches `PathPrefix` on
  the configured bucket names (S3 path-style URLs put the bucket name
  first in the path, so no prefix-stripping is needed) and forwards to
  `rustfs:9000` with `passHostHeader: true` (required — S3 SigV4 signs the
  `host` header, so whatever Host the browser sent when the URL was
  signed must reach rustfs unchanged, or signature verification fails).
  Keep that router's bucket-name list in sync with `avatars_bucket` /
  `media_bucket` / `feeder_bucket`.
- **No Traefik in front (plain-HTTP dev stack):** there's no CSP at all in
  that path, so a bare `localhost:<published-9000-port>` `public_endpoint`
  works — see the `/deploy-full-e2e` flow in `CLAUDE.md`.

The client that signs `public_endpoint` URLs pins `region` to a fixed value
(`"us-east-1"` unless `storage.s3.region` overrides it) instead of letting
the SDK auto-detect it. Auto-detection does a live bucket-location request
against the endpoint being signed for — and the whole point of
`public_endpoint` is that it's reachable from a browser, not necessarily
from wherever the Django/Celery process signing the URL runs, so that
request can't be relied on to succeed.

**DB overrides settings.json at runtime.** `storage.s3` (like other
sections) is seeded into the `RuntimeConfig` table on first run and served
from there — Redis-cached — ahead of `settings.json`. Editing the file
after `seed_config` has already run does **nothing** until the matching DB
row is updated too (Settings page in the UI, or
`RuntimeConfig.objects.filter(key="storage.s3")` in a shell) and the cache
entry is invalidated (`settings.config.invalidate_cache("storage.s3")`).

#### Storage provider

`storage.provider` selects the object-store provider behind the backend's
`ObjectStore` interface. It is optional and defaults to `s3`, which covers
RustFS, MinIO and AWS S3 through `boto3`; the `storage.s3` keys above are
unchanged. Resolution order: runtime config `storage.provider`, then the
`STORAGE_PROVIDER` environment variable, then `s3`. The provider is resolved
lazily on first use and cached, so a change takes effect after the backend
processes (`suspicious`, `suspicious_celery`, `suspicious_celery_beat`) are
recreated.

An unknown name raises `StorageConfigError` ("Unknown storage provider 'x';
registered providers: gcs, s3") on first use. It is also rejected when the process
starts: `SuspiciousConfig.ready()` raises `ImproperlyConfigured` ("Unknown
storage provider 'x' (from env STORAGE_PROVIDER)", or "from settings.json
storage.provider", listing the registered providers), so gunicorn, the Celery
worker and Celery beat refuse to boot, not only `manage.py` (which also reports
it as the system check `storage.E001`). A bad value set only through the
runtime config (DB) is not seen at startup and still fails on first use.

The legacy bucket-per-email tag scanner (`tasp/cron/fetch_emails.py`) needs a
provider that supports free-form bucket tags.

The store configuration, credentials included, is cached per process. After
rotating `storage.s3.secret_key`, recreate the backend processes; the 60 s
runtime-config cache no longer applies to it.

botocore honours `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY`; `minio-py` did not.
If a proxy is set in the container environment, list an external
`storage.s3.endpoint` in `NO_PROXY` or storage traffic goes through the proxy.


#### Setting up storage on the web page

Superusers can set the provider, address, sign-in, keys and bucket names on **Settings > Storage**. A save
runs the bucket test on the typed values first and is refused if a bucket fails. It applies to every process
within about a minute, with no restart, and what is saved there is kept over `settings.json` at each deploy.

- A new S3 address (endpoint or signed-link address), or going back to stored keys, needs the secret key typed
  again. Two purposes cannot be given the same bucket. If no bucket exists yet, the save creates the feeder's.
- A change of provider, address, universe domain, project or bucket name asks for a confirmation: **files
  are not copied**. Copy them yourself first if you need the old mails, attachments, reports and avatars.
- Typed secrets are stored as `integrations.storage.s3_secret_key` and
  `integrations.storage.gcs_service_account_json` (Vault, or the database encrypted with
  `SECRETS_MASTER_KEY`); the old `storage.*` paths are read while these are empty.
- Still in files: `storage.gcs.api_endpoint`, `AI_BUNDLE_HOSTS` (the page shows the line to set), and the
  report bucket, which is a setting of the Markdown report connector.

Avatars are served by the backend, so browsers need no access to the store.

#### Sign-in without stored keys

A deployment can use its platform's own identity, so that there is no storage key to rotate or leak.

**AWS S3** (`storage.s3.credentials`):

| Value | Meaning |
|---|---|
| `keys` (default) | `access_key` and `secret_key`. RustFS and MinIO use this. |
| `platform` | The IAM role of the workload: IRSA, EKS Pod Identity or an instance profile. Stored keys are ignored. The AWS library finds and renews the credentials. |

`platform` needs `secure` and, if set, `public_secure` to be `true`: a temporary session token travels with
every request and signed link. Set `endpoint` to the regional one (`s3.<region>.amazonaws.com`) and `region`
to match.

The role needs, on your buckets and their objects: `s3:ListBucket`, `s3:CreateBucket` (or create the buckets
yourself), `s3:GetObject`, `s3:PutObject`, `s3:DeleteObject`, `s3:AbortMultipartUpload`, and the
`Get`/`PutObjectTagging` and `Get`/`PutBucketTagging` actions. It also needs `s3:ListAllMyBuckets`, which AWS
only accepts on `"Resource": "*"`.

S3 bucket names are global: give every bucket a unique name (the keys are in the table under Google Cloud
Storage below, plus `feeder_bucket`, `web_bucket`, `media_bucket` and `avatars_bucket`). A default name can
belong to someone else.

**Limit:** a link signed with temporary credentials stops working when that session ends, whatever
lifetime was asked for. Model retraining hands out upload links for 4h15 when a job starts, so on AWS with
`platform` a long training run can fail when it uploads the model.

**Google Cloud Storage** uses `storage.gcs.credentials: adc` (the default), which covers Workload Identity.
The service account needs object access and `storage.buckets.get` on the buckets, and the right to sign
links as itself (`roles/iam.serviceAccountTokenCreator` on its own account). For a sovereign cloud such as
S3NS, also set `storage.gcs.universe_domain` (for example `s3nsapis.fr`), and list `storage.` and
`iamcredentials.` under that domain where a proxy rule names the Google hosts.

The Helm chart in this repository has no service account setting: binding an IAM role or Workload Identity
to the pods needs an edit of its templates.

For model retraining and bundle loading, set `AI_BUNDLE_HOSTS` to the storage host **with its port**, or every
link is refused: `s3.<region>.amazonaws.com:443`, or `storage.<universe_domain>:443`
(`storage.googleapis.com:443` on Google Cloud).

After a change, run `make seed-config` (if you edited `settings.json`) and recreate the backend and Celery
containers: each keeps the client it first built. Then test with the **Test** button on Settings > Storage.

#### Google Cloud Storage (`storage.gcs`)

Set `storage.provider` to `gcs` to use Google Cloud Storage. The provider is
imported only when selected. The section is backend-only (the email feeder
never receives it).

A feeder configured by the backend uploads through links the active provider
signs. **Still to do:** the backend reads `feeder_bucket` and the avatar, media and feeder bucket
names from `storage.s3`. Keep a `storage.s3` section when selecting `gcs`.

Bucket names are global on GCS. Set explicit, unique names and never keep the
defaults, which anyone could claim; the system check `storage.W001` warns while
they are in use. `suspicious-media` and `suspicious-avatars` are set with
`storage.s3.media_bucket` and `storage.s3.avatars_bucket`. The other four are set with
`storage.s3` keys too (or an environment variable of the same purpose, which wins):

| Purpose | `storage.s3` key | Environment variable | Default |
|---|---|---|---|
| Mail preview images | `previews_bucket` | `MAIL_PREVIEW_BUCKET` | `mail-previews` |
| URL screenshots | `screenshots_bucket` | `SCREENSHOT_BUCKET` | `analyzer-screenshots` |
| AI model bundles | `ai_models_bucket` | `AI_MODELS_BUCKET` | `ai-models` |
| AI training datasets | `ai_datasets_bucket` | `AI_DATASETS_BUCKET` | `ai-datasets` |

A Django setting of the same name as the variable is read as well (before the key), and the preview
retention sweep uses the configured preview bucket. A bucket name left empty keeps the default, so
nothing changes for existing deployments; `storage.W001` lists any of the six still on its default.
Web submissions still create one bucket per submission until a prefix mode is added (known limitation,
on the backlog).

| Key | Default | Meaning |
|---|---|---|
| `project` | ADC project | Project used for bucket creation and listing. |
| `location` | US multi-region | Location for buckets created by `ensure_bucket`. Google creates them in the US multi-region when this is unset, so set it explicitly. |
| `credentials` | `adc` | `adc` (Application Default Credentials), `service_account` or `anonymous` (emulator only). |
| `service_account_json` | none | Secret. The service account key as a JSON string; required when `credentials` is `service_account`. A parse failure names the key and never echoes the content. |
| `universe_domain` | `googleapis.com` | Sovereign cloud domain, for example `s3nsapis.fr`. The API, signed link and signing addresses come from it, and the credentials must belong to it. |
| `api_endpoint` | Google | Emulator or private endpoint, for example `http://fake-gcs:4443`. Use with `credentials: anonymous` for an emulator. Signed URLs use this host, so a private endpoint yields URLs browsers cannot reach, and the bearer token is sent to it: set it only to trusted endpoints. |
| `signing_service_account_email` | ADC email | Service account used for keyless signed URLs. The ADC credential is refreshed first, because a Compute credential reports `default` until refreshed. |

Signed URLs: a service account key signs offline. With ADC and no key, the
store signs through the IAM `signBlob` API (keyless) and refreshes expired
credentials on each use. With no signing identity (anonymous, or ADC that
cannot resolve an email) presigning fails with an `invalid` error and the
`presign_put` capability is not advertised. A presigned PUT created with a
`content_type` signs that header, so the uploader must send the identical
`Content-Type`.

IAM permissions:
- Object access on each bucket (for example `roles/storage.objectAdmin`).
  `objectAdmin` alone is not enough: `storage.buckets.get` on each bucket is
  also required (existence checks, labels).
- `storage.buckets.list` at project level for the health check. Under least
  privilege without it, the store reports unhealthy.
- `storage.buckets.create` if the application creates buckets.
- `roles/iam.serviceAccountTokenCreator` on the signing service account, for
  keyless signed URLs.

Proxy: the storage, IAM Credentials, OAuth2 and metadata hosts
(`storage.googleapis.com`, `iamcredentials.googleapis.com`,
`oauth2.googleapis.com`, `metadata.google.internal`) must be reachable
through the proxy or listed in `NO_PROXY`.

The secret `storage.gcs.service_account_json` can be seeded into Vault with
`deployment/scripts/seed-vault-secrets.sh` (`GCS_SERVICE_ACCOUNT_JSON`). It may
also be given as a JSON object instead of a string.

Labels: bucket labels are replaced as a whole set. Keys must be lowercase
letters, digits, `_` or `-`, start with a letter, and be at most 63
characters. Values use the same characters and may be empty. At most 64 labels
are allowed. A label set that breaks this is rejected before any request is
sent.


#### Feeder fast metadata

`fast_metadata` (default `false`) controls the email-ingestion fast path. The
email-feeder always writes a per-email `email.json` (parsed addresses, subject,
body, headers, attachment sha256) next to each `.eml`. When `fast_metadata` is
`true`, the backend builds its `EmailDataModel` directly from that JSON —
sha256-verified against the on-disk attachments — instead of re-opening and
re-parsing the `.eml`. Any validation error, sha256 mismatch, or missing field
falls back to `parse_email`, so the worst case equals the legacy behavior.

| Value | Behavior |
|---|---|
| `false` (default) | Backend always re-parses the `.eml` (legacy). |
| `true` | Backend reads `email.json`; falls back to `parse_email` on any mismatch. |

Enable only after end-to-end parity (fast path vs `parse_email` produce
identical `Mail` rows) is green in staging.

### 2.7 Integrations

#### Cortex (required for analyzers)

```json
"cortex": {
    "url": "http://cortex:9001",
    "api_key": "CHANGE_ME",
    "webhook_secret": "CHANGE_ME_LONG_RANDOM_STRING",
    "stale_job_timeout_seconds": 7200,
    "analyzers": {
        "header":    "Mail_Header_Analyzer_1_0",
        "ai":        "AI_Mail_Analyzer",
        "sandbox":   "ThreatGridOnPrem_1_0",
        "yara":      "Yara_Boosted_3_2",
        "file_info": "FileInfo_8_0"
    }
}
```

| Key | Type | Default | Notes |
|---|---|---|---|
| `url` | string | — | Cortex API base URL. |
| `api_key` | string | — | Cortex API key. Generate via Cortex → Organization → User → API keys. |
| `webhook_secret` | string | `""` (disabled) | Bearer token Cortex sends to `POST /api/cortex/webhook/`. Compared via `hmac.compare_digest` to defeat timing oracles. Empty → webhook returns 503; configure Cortex with the matching shared secret. |
| `stale_job_timeout_seconds` | int | `7200` (2 h) | `CaseAnalyzerJob` rows pending past this window are auto-failed by the `fail_stale_jobs` Celery task every 600 s, so cases never stall when Cortex drops a delivery or loses a job in a restart. Raise it only if an analyzer legitimately runs longer. Cortex fails any job that runs past its own `job.timeout` (30 minutes by default), so a job still InProgress after that is orphaned, usually by a Cortex restart (Cortex keeps jobs in Elasticsearch, so they do not disappear). Set this to `job.timeout` plus a margin for queue wait, for example `3600`; a value under the Cortex timeout fails jobs that are still running. |
| `analyzers` | object | — | Analyzer names must match those installed in your Cortex instance, exactly. `ai` is the exception: there is no Cortex AI analyzer any more. It only names the `Analyzer` row that carries the AI vote of the `ai_model` connector (its ledger row, its weight, the historical Cortex AI reports); absent, the name is `AI_Mail_Analyzer`. Keep it on an upgraded instance, see [AI inference](docs/getting-started/ai-inference.md#10-upgrading-an-existing-instance). |

The webhook view writes `cortex_job_processed:<jobId>` into the Redis cache with a 1 hour TTL on first delivery; duplicate Cortex retries short-circuit there. The cron fallback (`update_ongoing_cases`, every 300 s) covers any delivery that is missed entirely.

#### ChromaDB (AI vector store)

```json
"chromadb": {
    "url": "http://chromadb:8000",
    "host": "chromadb",
    "port": 8000,
    "collection_name": "suspicious_mails",
    "ssl_verify": false,
    "token": ""
}
```

Holds the processed-mail embeddings (collection `suspicious_mails`) that the
`ai_model` connector's campaign detection searches for similar mails, and that
the `chromadb` connector prunes daily. `collection_name` must match between the
two, or the cleanup misses the collection.
For the AI inference stack (`ai_inference`, the `ai_model` connector and its `url` and `token`), see
[AI inference: set up, deploy and operate](docs/getting-started/ai-inference.md).
`token` (secret) is sent as `X-Chroma-Token`; when empty the app falls back to
the `CHROMA_TOKEN` environment variable. Requests without it are rejected by
`chromadb_proxy`. See [Internal service authentication](#internal-service-authentication).

#### TheHive (optional)

```json
"thehive": {
    "enabled": false,
    "url": "https://thehive",
    "api_key": "CHANGE_ME",
    "verify_ssl": false,
    "custom_field": "",
    "email_sender": "",
    "tags": "",
    "certificate_path": "/app/cert.pem",
    "user": "exemple@user.com"
}
```

Alerts in TheHive for challenged cases and phishing campaigns. `enabled` here is no longer read: the connector's switch in Settings > Connectors decides. Challenged cases go to TheHive once the connector is on and has an address and a key; until then the CERT users are mailed.

#### Watcher (optional)

```json
"watcher": {
    "enabled": false,
    "url": "https://watcher",
    "api_key": "CHANGE_ME",
    "timeout": 10,
    "verify_ssl": false
}
```

`enabled` here is no longer read: the connector's switch in Settings > Connectors decides.

#### MISP (optional)

```json
"misp": {
    "default_tags": {
        "tlp": "clear",
        "pap": "clear",
        "categories": ["MalSpam", "Phishing"]
    },
    "instances": {
        "primary": {
            "url": "http://misp",
            "api_key": "CHANGE_ME",
            "ssl_verify": false,
            "ssl_ca_certs": "/etc/ssl/certs/ca-certificates.crt"
        },
        "secondary": {
            "url": "https://secondary-misp",
            "api_key": "CHANGE_ME",
            "ssl_verify": false,
            "ssl_ca_certs": "/etc/ssl/certs/ca-certificates.crt"
        }
    }
}
```

Allows pushing indicators of compromise to one or more MISP instances.

### 2.8 Authentication

```json
"authentication": {
    "oidc": {
        "server_url": "https://oidc-server",
        "client_id": "client-id",
        "client_secret": "client-secret"
    },
    "ldap": {
        "server_uri": "ldaps://ldap",
        "bind_dn": "ou=Applications,ou=Gresources,o=Group",
        "bind_password": "CHANGE_ME",
        "base_dn": "ou=People,o=group",
        "filter": "(&(mail=%(user)s)(Tpresent=true)(!(ou=admin)))",
        "verify_ssl": true
    }
}
```

Configure either OIDC or LDAP (or both).

**No file is needed.** A superuser sets both on **Settings > Sign-in**, where each can be tested before it is
saved. Changes apply at the next sign-in. What is saved there is kept over `settings.json` at each deploy.
After editing these sections in `settings.json`, run `make seed-config` or `make deploy`: `make up` leaves
saved sections alone.
Secrets are stored as `integrations.ldap.bind_password` and `integrations.oidc.client_secret`. A
`ca_certificate` field (PEM) in either section trusts your own certificate authority. Only superusers can
change these: the chosen server decides who signs in, to any account. `verify_ssl` and the certificate apply
to LDAP; OIDC certificates are always checked.

**LDAP TLS verification.** `verify_ssl` defaults to `true` (full certificate and host name check). Setting it to `false` exposes the bind password to anyone on the network path and logs a warning at each connection: use it only for a local test server. For your own certificate authority, set `ca_certificate` (PEM) or paste it on Settings > Sign-in. Both settings govern **both** LDAP code paths below.

**Two independent LDAP query paths.** This `filter` field (default `(uid=%(user)s)`) only controls the *login* search — `django_auth_ldap`'s `AUTH_LDAP_USER_SEARCH`, used when a user authenticates. A second, separate query — the periodic profile sync in `profiles/profiles_utils/ldap.py` (`Ldap.get_search_results`, run every 10 min by the `sync_user_profiles` Celery beat task for every active user) — is **not** driven by this config field at all. It uses a filter hardcoded in that module, matching on `mail`, and further restricted by two attributes (`Tpresent`, `TpreferredFirstName`) that are not part of any standard LDAP schema (core/cosine/inetOrgPerson) — they assume a directory-specific schema extension. Against a plain-vanilla test LDAP server without that extension, this search silently returns zero results (not an error) for every user, so profile sync, CISO auto-detection, and directory-derived group membership will appear to do nothing. If you're standing up a local test directory (e.g. `osixia/openldap`) to exercise this path, either extend its schema to define those two attributes or drive `Ldap.process_search_results()` directly with hand-built search results in the shape python-ldap would return.

### 2.9 Company Domains

```json
"domains": ["testgroup.com"]
```

Used to identify internal senders, auto-create users, and reduce false positives on domain matching.

### 2.10 Email & Notification

Controls SMTP settings, email content, links and social icons.

**No file is needed.** Admins and superusers set all of this on **Settings > Outgoing mail** (except
`api_base`, `smtp.timeout` and `domain_aliases`), where a test mail can be sent. What is saved there is kept
over `settings.json` at each deploy, and the password is stored as `integrations.smtp.password`. The sender
address is `branding.contact_email`. The feeder's reply is sent from the SMTP login, or from the sender
address when there is no login.

```json
"email": {
    "api_base": "https://suspicious.test/api/",
    "smtp": {
        "server": "smtp.server.local",
        "port": 25,
        "username": "smtp_user",
        "password": "smtp_password",
        "tls": true,
        "timeout": 10
    },
    "content": {
        "footer": "Limited Distribution",
        "team_name": "Your Cybersecurity Team",
        "global_domain": "test.com",
        "website": "https://www.test.com/en"
    },
    "links": {
        "submissions":       "https://suspicious.test/submissions",
        "security_contact":  "mailto:security@test.com",
        "security_text":     "security@test.com",
        "inquiry":           "mailto:inquiry@test.com",
        "inquiry_text":      "inquiry@test.com",
        "glossary":          "https://glossary.local"
    },
    "socials": {
        "facebook":  "https://fr-fr.facebook.com/test",
        "twitter":   "https://x.com/test",
        "instagram": "https://www.instagram.com/test",
        "linkedin":  "https://www.linkedin.com/company/test",
        "youtube":   "https://www.youtube.com/test"
    },
    "templates": {
        "acknowledgement": "Suspicious – Submission Registered",
        "review":          "Your submission n°{case_id} has been reviewed as: {result}",
        "final":           "SUSPICIOUS EMAIL ANALYSIS - Your analysis [{case_id}] is completed"
    }
}
```

#### Key fields

| Key | Description |
|-----|-------------|
| `api_base` | Base URL used to build challenge/portal links inside emails |
| `smtp.tls` | Enable STARTTLS on the SMTP connection |
| `smtp.timeout` | Seconds to wait for the SMTP server before giving up (default `10`); a failed send is retried by the `smtp_notify` connector |
| `content.team_name` | Team name shown in email body and footer |
| `content.global_domain` | Domain shown as a global link in the email footer |
| `links.security_contact` | `mailto:` URI for the security team — used in Dangerous verdict emails |
| `links.glossary` | Link to your cybersecurity glossary, shown in all email footers |
| `links.inquiry` | `mailto:` URI shown in the footer for general questions |
| `templates.*` | Subject line templates. `{case_id}` and `{result}` are interpolated at send time |

#### Mail images

CERT and Admin users upload them on **Settings > Branding**: the company logo (top of the mails) and the Suspicious logo (only the reply to a submission without an attached mail). PNG, JPEG, GIF or WebP up to 1 MB, stored as PNG within 600 by 400 pixels in `storage.s3.media_bucket` and sent as inline attachments. `email.logos` is no longer read: `make up`, `make deploy` and the Helm migrate job move an existing company logo (`company-png`, `company-svg` or `company`) and reply banner (`acknowledge-badmail`) into the object store once. A logo given as a web address is not downloaded; upload the file. After a Reset or an upload the old value is never moved again. A feeder run from its own `config.json` no longer reads `mail.logos`: upload the images, and set `s3.media_bucket` in that file if the backend uses another bucket than `suspicious-media`. With `storage.provider` set to `gcs` the feeder still reads `storage.s3`, so an uploaded image does not reach its reply.

### 2.11 Observability

```json
"observability": {
    "opentelemetry": {
        "enabled": false,
        "service_name": "suspicious",
        "otlp_endpoint": "http://tempo:4318"
    }
}
```

| Key | Type | Default | Description |
|---|---|---|---|
| `enabled` | bool | `false` | Enable OTel tracing. Set `true` in production. |
| `service_name` | string | `"suspicious"` | Service name shown in Tempo/Grafana. |
| `otlp_endpoint` | string | `"http://tempo:4318"` | OTLP HTTP collector URL. Use `http://tempo:4318` when Tempo runs in the monitoring Docker profile. |

**Example production configuration:**

```json
{
  "observability": {
    "opentelemetry": {
      "enabled": true,
      "service_name": "suspicious-prod",
      "otlp_endpoint": "http://tempo:4318"
    }
  }
}
```

#### `observability.disk`: free disk space

```json
"observability": {
    "disk": {
        "paths": [{"label": "database", "path": "/watch/db"}],
        "warn_percent": 80,
        "critical_percent": 90,
        "alert_email": "soc@meridian.example",
        "reminder_hours": 24
    }
}
```

| Key | Type | Default | Description |
|---|---|---|---|
| `paths` | list | the logs (`/app/log`) and case work directory (`/app/case`) | Filesystems to watch, as `"/path"` or `{"label", "path"}`. A path the container does not have is skipped. To watch the database or the object store, mount their volumes read-only into the Celery beat container (see `docs/operations/disk-monitoring.md`). |
| `warn_percent` | number | `80` | Used share that is a warning. |
| `critical_percent` | number | `90` | Used share that is critical (never below the warning). |
| `alert_email` | string or list | none | Who is mailed when a filesystem crosses a threshold, as a reminder while it stays there, and when it is back to normal. Without it the check only logs. |
| `reminder_hours` | number | `24` | Hours between two reminders while a filesystem stays at or above the warning. |

`GET /api/health/` reports the same figures under `disk` without ever failing the probe. The beat task `check_disk_space` runs every 10 minutes.

To collect traces, set `observability.opentelemetry.enabled` to `true` (above)
and start the Tempo + Grafana stack manually from its compose files under
`deployment/docker/monitoring/` (Grafana serves on port 3000). The old
`make monitor-up` target has been removed.

## 3. `email-feeder/config.json` — Email Ingestion Service

**Docker Compose installs do not need this file.** The feeder takes its mailboxes, check interval, IMAP IDLE and
attachment limits from the backend: an Admin or superuser sets them on **Settings > Email feeder**, where each
mailbox can be tested. `make up` and `make deploy` import an existing file once (`import_feeder_config`);
certificate files are imported with their mailbox. What follows describes the file for a feeder run without the config
API, and for the Helm chart. A feeder that has a token but whose backend has no mailbox configured yet also
reads the mailboxes of this file.

Created by `make init` from `config-sample.json` if absent.

### 3.1 Mail Connectors (IMAP / IMAPS)

```json
"mail-connectors": {
    "imap": {
        "imap-dev": {
            "enable": true,
            "host": "localhost",
            "port": 3143,
            "login": "imap_user",
            "password": "imap_password",
            "mailbox_to_monitor": "INBOX"
        }
    },
    "imaps": {
        "imaps-dev": {
            "enable": false,
            "host": "localhost",
            "port": 3993,
            "login": "imap_user",
            "password": "imap_password",
            "certfile":    "/path/to/dev/certfile.pem",
            "keyfile":     "/path/to/dev/keyfile.pem",
            "rootcafile":  "/path/to/dev/rootcafile.pem",
            "mailbox_to_monitor": "INBOX"
        },
        "imaps-prod": {
            "enable": false,
            "host": "localhost",
            "port": 3993,
            "login": "imap_user",
            "password": "imap_password",
            "certfile":    "/path/to/prod/certfile.pem",
            "keyfile":     "/path/to/prod/keyfile.pem",
            "rootcafile":  "/path/to/prod/rootcafile.pem",
            "mailbox_to_monitor": "INBOX"
        }
    }
}
```

You can define as many named connectors as needed. Set `"enable": false` to
deactivate a connector without removing it.

> The feeder needs **at least one enabled connector**. With every connector
> disabled it logs `No mailboxes were successfully set up … Exiting` and the
> container restart-loops. This is expected when you run the stack without a
> mailbox to poll; it does not affect the backend or UI.

| Key | Description |
|-----|-------------|
| `host` / `port` | IMAP(S) server address and port |
| `login` / `password` | Mailbox credentials |
| `certfile` / `keyfile` / `rootcafile` | Client certificate paths (IMAPS only) |
| `mailbox_to_monitor` | Folder to poll — usually `INBOX` |

### 3.2 Working Directory & Polling

```json
"working-path": "/tmp/suspicious",
"timer-inbox-emails": 10
```

| Key | Description |
|-----|-------------|
| `working-path` | Temporary directory for fetched emails, attachments, and processing queue |
| `timer-inbox-emails` | Polling interval in seconds |

### 3.3 Polling mode (`imap-idle`)

```json
"imap-idle": true
```

| Key | Default | Description |
|-----|---------|-------------|
| `imap-idle` | `true` | With exactly one enabled IDLE-capable mailbox, the feeder blocks in IMAP IDLE and fetches on arrival instead of sleeping `timer-inbox-emails` seconds between polls. Set `false` to force interval polling everywhere. With several enabled mailboxes it always polls. |

### 3.4 Storage and outgoing mail (from the backend)

The feeder has no `s3` or `mail` block in `config.json` (`config-sample.json`
does not ship them). When `BACKEND_URL` and `FEEDER_API_TOKEN` are set in
`deployment/.env`, it fetches them at boot from `GET /api/config/feeder/` (see
[Config authority](#config-authority-shared-config-across-services)) and merges
them with the local `mail-connectors`, `working-path`, `timer-inbox-emails` and
`imap-idle`. They are configured once, in `settings.json`:

| Feeder uses | Source in `settings.json` |
|---|---|
| S3 endpoint, `access_key`, `secret_key`, `secure` | `storage.s3.*` |
| SMTP `server`, `port`, `username`, `password`, `tls` | `email.smtp.*` |
| Footer, team name, domain, website | `email.content.footer`, `team_name`, `global_domain`, `website` |
| Submissions portal, glossary, inquiry and security contacts | `email.links.submissions`, `glossary`, `inquiry`, `inquiry_text`, `security_contact`, `security_text` |
| Social links | `email.socials` |
| Mail images | uploaded on Settings > Branding, read from `storage.s3.media_bucket` |

The mail settings drive the acknowledgement sent when a forwarded message
cannot be processed; the keys are documented in [§2.10](#210-email--notification).

If either variable is empty, the feeder reads the whole configuration from the
local `config.json` instead, in which case it needs an `s3` block (`endpoint`,
`access_key`, `secret_key`, `secure`) and a `mail` block (the keys of the
`email.*` rows above, flattened). On a backend failure it falls back to the
last-good cache (`.config-cache.json`); with no cache it exits.

---

## Runtime config + secrets (DB + Vault)

In production, configuration is split across three tiers; `settings.json` stays
the dev/CI fallback for both.

- **Non-secret runtime config** now lives in the **database**
  (`settings.RuntimeConfig`). It is seeded from `settings.json` by
  `python manage.py seed_config` (run automatically by `make deploy`), editable
  from the Django admin, and read in code via `settings.config.get_config` /
  `settings.config.get_section`. When the DB has no seeded value, the accessor
  falls back to `settings.json`.
  A field changed on the connector page (Settings > Connectors) is kept when `seed_config` runs again,
  until `settings.json` holds the same value; the command prints the names of such fields. To hand one
  back to the file sooner, remove it from the row's `page_values` in the Django admin and seed again.
  Edits made in the Django admin to `value` are still overwritten.
- **Secrets** (API keys, passwords, the Django secret key) live in **HashiCorp
  Vault** (KV v2 at `suspicious/<dotted-key>`, field `value`), read via
  `suspicious.secrets.get_secret` using AppRole auth. When `VAULT_ADDR` is unset,
  secrets fall back to `settings.json` / `settings.ci.json`. **Leave `VAULT_ADDR`
  unset for local development** — Compose defaults it to empty, so the backend
  uses the `settings.json` fallback. Set it only once Vault is provisioned;
  otherwise the backend fails fast at boot trying to reach Vault.
- **Schema caveat:** `settings.json` must still keep schema-valid dummies for
  `app.secret_key` and `database.password` even under Vault — the boot-time
  schema check requires them, and the real values are overlaid from Vault when
  `VAULT_ADDR` is set.

- **Secrets without Vault (encrypted in the database).** Where Vault is not run (for example
  Kubernetes), set `SECRETS_MASTER_KEY` instead and the Settings UI can change connector secrets
  (TheHive and Watcher API keys, and the other connector secrets). The value is stored in
  `settings.StoredSecret`, encrypted with Fernet (AES-128-CBC and HMAC-SHA256), with the secret's own
  name sealed inside the ciphertext so a row copied onto another key does not decrypt. Rules:
  - Vault wins when `VAULT_ADDR` is set; with neither Vault nor a master key, secrets stay read-only
    from `settings.json`, as before (the UI answers 409 "secret store not configured").
  - A stored value beats the `settings.json` value; with no stored row, `settings.json` is used, so
    nothing changes until the first UI save.
    If a stored value differs from a non-empty `settings.json` value, the app logs a warning once per
    process with the key name (never the values), and the connector's Test button adds "A value saved in
    the UI overrides settings.json for ...", because a later change to `settings.json` (for example a
    rotation in Vault that is rendered into it at pod start) is otherwise ignored silently.
  - `SECRETS_PREFER_SETTINGS=1` (also `true` or `yes`) reverses the order: a non-empty `settings.json`
    value wins and the stored value is only the fallback for keys `settings.json` leaves empty. Use it where
    `settings.json` is rendered from Vault (GKE with the Vault Secrets Operator): Vault stays the source of
    truth for the keys it provides, and the UI store only serves keys Vault does not. If the database is unreachable the `settings.json` value
    is used, with a warning.
  - `app.secret_key` and `database.password` are never kept in the database.
  - Generate a key with `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`
    and give it to every backend pod (a Kubernetes Secret, not the ConfigMap or `settings.json`).
    **Losing the key loses the stored values** (re-enter them in the UI); back it up like a password.
  - Rotation: set `SECRETS_MASTER_KEY=<new>,<old>`. Reads accept both; a value is re-encrypted with the
    new key the next time it is saved. Drop `<old>` once every secret has been saved again.
  - A wrong key stops the read with an error naming the secret, never its value. A change made in the UI
    reaches the other pods within 60 seconds.

See [deployment/VAULT.md](./deployment/VAULT.md) for the secret map, prod
bring-up order, and the dev/CI path.

### Config authority (shared config across services)

The **config authority** is a scoped HTTP endpoint that lets backend services
pull their effective configuration at boot instead of maintaining separate
copies of shared values.

#### Scopes

| Scope | What it holds |
|-------|---------------|
| `shared` | `storage.s3`, all `email.*` sections, `branding` — values used by more than one service. Never requested directly; always merged into a real scope. |
| `backend` | Integration settings (Cortex, TheHive, MISP, ChromaDB, LDAP/OIDC) and auth config. |
| `feeder` | The mailboxes with their passwords and the feeder options (only for the `feeder` account, once a mailbox was configured), plus `shared`. |

`manage.py seed_config` seeds each `settings.json` section into its scope.

#### Endpoint

```
GET /api/config/{scope}/
```

Returns the effective config for `scope`: the `shared` sections merged with the
scope's own sections. Non-secret fields come from the DB; secret leaves are
overlaid from Vault. Response always carries `Cache-Control: no-store`, is
throttled at 30 req/min, and is never written to application logs.

**Auth:** Knox token whose user belongs to the Django group named after the
scope. Superusers may read any scope.

```bash
# Example — fetch the feeder scope (requires TLS via Traefik in production)
curl -s -H "Authorization: Token <feeder-token>" \
  https://suspicious.example.com/api/config/feeder/
```

#### Provisioning

```bash
# Seed config sections into the DB (already run by `make deploy`)
docker compose exec suspicious python manage.py seed_config

# Create the feeder service account and print its Knox token (run once)
docker compose exec suspicious python manage.py create_service_token feeder
```

`create_service_token feeder` creates a `svc-feeder` user in the `feeder`
group and prints a Knox token. Paste it into `deployment/.env` as
`FEEDER_API_TOKEN`.

#### Effect on the email feeder

The feeder receives no storage key: it uploads each submission through signed
links and asks the backend to commit it, into `storage.s3.feeder_bucket`
(default `suspicious-feeder`). It fetches the storage address, SMTP settings and
branding from
`GET /api/config/feeder/` at boot when `BACKEND_URL` and `FEEDER_API_TOKEN`
are set. It writes a last-good cache (`.config-cache.json`, mode 0600) and
falls back to it on a backend blip; with no cache and no backend it exits
immediately. As a result, `email-feeder/config.json` holds only
`mail-connectors`, `working-path`, `timer-inbox-emails` and `imap-idle`
(see [§3](#3-email-feederconfigjson-email-ingestion-service)).

---

## Internal service authentication

Redis, Elasticsearch and ChromaDB refuse anonymous clients. All secrets are
random hex generated by `make init` (`scripts/gen-service-secrets.sh`; it only
fills missing values and never overwrites). Characters are limited to
`[A-Za-z0-9_.-]`.

| Variable | File | Used by |
|---|---|---|
| `REDIS_BROKER_PASSWORD` | `.env` | `redis_broker`, Django/Celery (Celery broker) |
| `REDIS_CACHE_PASSWORD` | `.env` | `redis_cache`, Django cache |
| `ES_SUSPICIOUS_USER` / `ES_SUSPICIOUS_PASSWORD` | `.env` | Django/Celery (least-privilege `suspicious_app` role on `suspicious-*`) |
| `ES_CORTEX_USER` / `ES_CORTEX_PASSWORD` | `.env` | Cortex (`cortex_app` role on `cortex*`) |
| `ELASTIC_PASSWORD` | `.env.data` (mode 600) | `elasticsearch` and `scripts/es-security-bootstrap.sh` only, never the application containers |
| `CHROMA_TOKEN` | `.env` | `chromadb_proxy` and the app |

**Resolution order in Django:** the environment variable first, then the
matching secret-store key (Vault / `settings.json`, e.g. `redis.broker_password`,
`integrations.chromadb.token`). A missing Redis password fails fast at startup.

**Why a proxy for ChromaDB:** the pinned Chroma release has no built-in
token authentication, so `chromadb` sits on an internal-only network and
`chromadb_proxy` (nginx) checks the `X-Chroma-Token` header before forwarding.

**Redis cache timeouts:** the Django cache connection uses
`socket_timeout` and `socket_connect_timeout` of 3 s (`REDIS_CACHE_OPTIONS` in
`suspicious/settings.py`, not configurable). The cache only serves short
`add`/`get`/`set`/`delete` calls (per-case reconcile lock, feeder fetch lock,
webhook `jobId` dedup), so a hung or very slow `redis_cache` fails fast with a
cache error after 3 s instead of blocking a request or worker. Look at
`redis_cache` first when you see those errors.

**Limitations:** traffic between containers on the internal network is plain
HTTP/TCP (no TLS); the credentials protect against anonymous or
compromised-neighbour access, not against sniffing on the Docker host. The Helm
chart is not yet configured for service authentication.

`make db-auth-check` verifies that each service rejects anonymous access and
accepts the configured credential. Existing deployments upgrade with
`make db-auth-migrate` (see [Deploy & Rollback](docs/operations/deploy.md)).

## Best Practices

- **Never commit secrets** — use environment variable injection, Docker secrets, or a secrets manager in production.
- **Enable SSL/TLS everywhere in production** — IMAPS connectors, database, Cortex, MISP, TheHive.
- **Customize before first run** — set `secret_key`, `allowed_hosts`, `csrf_trusted_origins`, and branding assets before exposing the stack.
- **Back up before changing credentials** — modifying `MYSQL_*` after first run requires dropping the database volume, which erases all data.
- **Run `make init`** before `make up` on every fresh deployment to catch missing files and permission issues.

---

## Launch

Once `.env`, `settings.json`, and `config.json` are complete, build and start,
then initialise the database on the **first run** (the backend stays unhealthy
until migrations are applied):

```bash
docker compose build suspicious suspicious_ui
make up
make migrate
make seed-config
make createsuperuser
```

The full stack starts: web UI, API, database, email-feeder, Cortex, RustFS,
Elasticsearch, ChromaDB, Traefik, and Vault. `make seed-config` loads the
non-secret runtime config into the database (see [Runtime config + secrets](#runtime-config-secrets-db-vault)).
See [INSTALL.md](./INSTALL.md) for the step-by-step walkthrough and verification.

---

## Related Documentation

| Document | Description |
|----------|-------------|
| [INSTALL.md](./INSTALL.md) | Full installation and deployment instructions |
| [deployment/README.md](./deployment/README.md) | Deployment-specific instructions |
| [deployment/VAULT.md](./deployment/VAULT.md) | Vault secrets + DB runtime-config runbook |
| [README.md](./README.md) | Project overview, features, and usage |
| [CONTRIBUTING.md](./CONTRIBUTING.md) | Development and contribution guidelines |