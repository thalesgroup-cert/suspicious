# Minimal stack with add-ons, and a setup guide on every connector

Date: 2026-12-24. Status: waiting for approval.

## Intent
A new operator should get a working Suspicious quickly, then add what they need, one add-on at a time, with the instructions in the product where they need them.

"Minimal" means the platform alone. Cortex is the first add-on (decided).

## Goals
- A fresh install starts only the core and is healthy.
- Turning on an add-on is one line in `.env` plus one command.
- Every connector page says how to get its service, start it and configure it.
- An existing install that upgrades keeps every service it runs today.

## Non-goals
- No change to the GKE Helm chart.
- No start or stop of containers from the web UI. The app gets no access to Docker.
- No change to how verdicts are computed.
- No new connectors.

## Today
- `deployment/docker-compose.yml` defines the stack. Only `ai_inference` (profile `ai`) and the database replica are optional.
- `suspicious` depends on `cortex` and `chromadb_proxy`. `cortex` depends on `elasticsearch` and the Docker policy proxy.
- Cortex, MISP, ChromaDB and SMTP notify are `enabled_by_default`.
- With no analysis engine enabled, nothing is dispatched and the case ends `analysis-incomplete`.
- The connector page shows the manifest description and `docs_url`. Only the template connector sets one.

## Approaches
1. **Profiles in the one compose file (chosen, my call).** Native to Compose, one file, `COMPOSE_PROFILES` in `.env` records what is installed.
2. **One compose file per add-on.** Easier to read alone, but every command needs the right `-f` list and it drifts.
3. **A generated compose file from an installer.** Flexible, but a second thing to maintain and hard to debug.

## Part 1: core and add-ons

| Set | Services |
|---|---|
| Core (no profile) | suspicious, suspicious_ui, celery, celery beat, db_suspicious, redis_broker, redis_cache, rustfs, mail_renderer, vault, traefik |
| `cortex` | cortex, elasticsearch, docker_proxy_cortex, docker_policy_cortex |
| `search` | elasticsearch |
| `chromadb` | chromadb, chromadb_proxy |
| `ai` | ai_inference (unchanged) |
| `feeder` | feeder |

- `depends_on` on an optional service gets `required: false` (Compose 2.20 or later; `make` checks the version).
- `.env.example` ships `COMPOSE_PROFILES=cortex`, the recommended first install. Empty it for the platform alone.
- **Upgrades:** `make up` and `make deploy` stop when `.env` has no `COMPOSE_PROFILES` line, and print the line that keeps today's services (`cortex,search,chromadb,feeder`, plus `ai` if in use). Nothing is dropped silently.
- `make up` runs the Elasticsearch security bootstrap only when a profile with Elasticsearch is active.
- Without the `search` or `cortex` profile, case search uses the database, as it already does when Elasticsearch is down.
- **Connector defaults on a fresh install:** an add-on that is not installed must not be an enabled connector. `make init` writes the enabled state that matches the chosen profiles. The manifest defaults stay as they are, so existing installs do not change.
- **No engine:** the Submit page and the Home page show one notice to users with `manage_settings`: "No analysis engine is enabled, so submissions are not analysed", with a link to the connector page.

## Part 2: setup guide per connector
- Each `connectors/contrib/<name>/` gets `SETUP.md` with fixed headings: **What it needs**, **Get it** (the compose profile to turn on, or where to get the service if self-hosted elsewhere), **Settings** (each field and where to find its value), **Check it** (Test connection, and what a failure usually means).
- A connector that needs no outside service says so in one line.
- The connector detail API returns the text. The connector drawer shows it open when the connector is disabled or its last test failed, and behind "Setup guide" otherwise.
- It is rendered as text with headings, lists and code blocks. No raw HTML.
- Guides hold no secrets and no real hostnames.
- A test fails any contrib connector without the file or one of the headings, and any compose profile a guide names that does not exist.

## Testing
- `docker compose config` for the empty set and for each profile: it resolves, and the services listed are the table above.
- A core-only stack boots healthy from empty volumes, takes a submission and shows the notice. This is run by hand on a scratch project name, not on the dev stack.
- Backend tests for the guide check and the API field; frontend tests for when the guide is open.
- A browser check file for the connector page and the notice.

## Risks
- An upgrade that adds the wrong profile line loses a service. The printed line and the hard stop are the guard.
- Guides go stale. The test only proves presence and profile names, not correctness.

## Order
1. Part 2 (guides): useful alone and carries no upgrade risk.
2. Part 1 (profiles).

Each part gets its own plan and branch.

## Left to the builder
How the guide is turned into page elements, and the exact wording of guides and notices.
