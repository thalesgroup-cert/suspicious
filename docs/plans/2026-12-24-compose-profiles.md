# Compose profiles Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:executing-plans (inline).

**Goal:** `docker compose up` starts the platform alone; Cortex, search, ChromaDB, the AI server and the feeder are compose profiles.

**Spec:** `docs/specs/2026-12-24-minimal-stack-connector-guides-design.md`, Part 1.

## Global Constraints

- Profiles: `cortex` = cortex, elasticsearch, docker_proxy_cortex, docker_policy_cortex; `search` = elasticsearch; `chromadb` = chromadb, chromadb_proxy; `ai` = ai_inference; `feeder` = feeder. Everything else has no profile.
- `.env.example` ships `COMPOSE_PROFILES=cortex`.
- `make up` and `make deploy` stop when `.env` has no `COMPOSE_PROFILES` line. Compose >= 2.20.
- Connector manifest defaults unchanged. An existing connector state row is never changed.

## Review Focus

- An upgrade must keep every service it runs today.
- A script that names a service on the command line activates it even when its profile is off: every such call is guarded.
- A script must not skip a check for a service whose profile is on but which is down.
- `--profile` on the command line replaces `COMPOSE_PROFILES`.
- The platform must boot and take a submission with no optional service.

### Task 1: profiles in the compose file
- Test `deployment/scripts/ci/test_compose_profiles.sh`: `docker compose config --services` for empty, each profile, and all, against exact sorted lists.
- `deployment/docker-compose.yml`: `profiles:` lines; `required: false` on `suspicious.depends_on.cortex` and `.chromadb_proxy`.
- `.env.example`: `COMPOSE_PROFILES=cortex` with a comment.

### Task 2: scripts follow the profiles
- `scripts/check-profiles.sh ENV_FILE` (missing line or old Compose: exit 1 and print the line to add, `cortex,search,chromadb,feeder,ai`); run by `make up` and `deploy.sh`. Test in the same test script.
- `Makefile`: drop `--profile ai`; ES bootstrap only when elasticsearch is active. `deploy.sh`, `db-auth-check.sh`, `network-check.sh`, `install.py`, `demo.sh`, `ci/db_auth_harness.sh`, `ci/bootstrap.sh`: act only on active services.

### Task 3: connector defaults follow the profiles
- `connectors.delivery.get_state`: when the env has `COMPOSE_PROFILES` other than `unset`, a new row for `cortex` or `chromadb` is enabled only if its profile is listed.
- `compose_apps.yaml`: web, worker and beat get `COMPOSE_PROFILES: "${COMPOSE_PROFILES-unset}"`.
- Test `connectors/tests/test_profile_defaults.py`.

### Task 4: no-engine notice
- Submit and Home, users with `manage_settings`, no enabled `analysis` connector: "No analysis engine is enabled, so submissions are not analysed", linking to the connector page.
- Vitest; browser check `docs/testing/browser-checks/no-engine-notice.md` + README line.

### Task 5: guide test, docs, boot proof
- `api/tests/test_connector_setup_guides.py`: a `--profile X` named in a guide exists in the compose file.
- CHANGELOG, CONFIG.md, getting-started, guides.
- Core-only boot on a scratch project from empty volumes: healthy, one submission, connector states.
