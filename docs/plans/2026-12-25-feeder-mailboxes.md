# Feeder Configuration on the Settings Page Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Admins configure the whole email feeder on the Settings page; the compose stack needs no `config.json`.

**Architecture:** The backend stores mailboxes (passwords and client keys in the secret store) and feeder options, and serves them on the existing `GET /api/config/feeder/`. The feeder refetches every 60 s and applies changes. `make up` creates the token and imports an old `config.json` once.

**Tech Stack:** Django 6 + DRF, `imaplib`, Python 3.15 feeder with Pydantic, React 19 + MUI, Docker Compose.

**Spec:** `docs/specs/2026-12-25-feeder-mailboxes-design.md`

## Global Constraints

- Configuration endpoints require `manage_feeder`, held by role `Admin` (superusers have every permission). The on/off switch and health stay on `manage_settings` (CERT and Admin).
- A password or client key is never returned to a browser, logged, or put in `SettingChange`. Secret names: `integrations.mailbox.<id>.password`, `integrations.mailbox.<id>.client_key`.
- Changing host, port or encryption needs the password again.
- Options and bounds: check interval 10 s (5 to 3600); IMAP IDLE on; largest attachment 25 MiB (1 to 100); attachments per mail 50 (1 to 500); total per mail 50 MiB (1 to 500).
- UI strings use American spelling. Test mails and hosts are made up (`.example`).
- Ruling on the spec: the feeder keeps reading `config.json` only when `BACKEND_URL` or `FEEDER_API_TOKEN` is absent (standalone development, e2e, the Helm chart). The compose stack always sets both.

## Review Focus

- Upgrade with a working `config.json` and an empty backend: after `make up` the same mailboxes are polled and the reply still sends.
- Backend or secret store down during a refetch: the feeder keeps its mailboxes, never drops to none.
- A mailbox whose login fails after a change: the others keep running and it is retried.
- A check interval of 3600 s: a page change is still picked up within about a minute.
- A CERT user calling a mailbox endpoint directly gets 403.

---

### Task 1: Model, permission, mailbox and option API

**Files:**
- Modify: `Suspicious/Suspicious/settings/models.py`, `profiles/models.py` or the file declaring `PERMISSIONS` users, `profiles/roles.py`, `suspicious/secrets.py`, `api/urls.py`
- Create: `settings/feeder.py`, `api/views/mailboxes.py`, `api/permissions/feeder.py`, migrations `settings/0021_mailbox.py` and the profiles permission migration
- Test: `api/tests/test_mailboxes.py`

**Interfaces:**
- Produces: `Mailbox(name unique, enabled=True, host, port, encryption in ("tls","none"), login, folder="INBOX", ca_cert="", client_cert="", created_at, updated_at)`
- Produces: `settings.feeder.FEEDER_OPTIONS: dict[str, Option]` with keys `feeder.check_interval_seconds`, `feeder.imap_idle`, `feeder.max_attachment_mb`, `feeder.max_attachments`, `feeder.max_total_mb` (reusing `Option`, `clean`, `default_of` from `settings/options.py`); `feeder_option(key) -> Any`
- Produces: `settings.feeder.secret_name(mailbox_id: int, field: str) -> str`
- Produces: `suspicious.secrets.delete_secret(key: str) -> None` (database row or Vault metadata and versions; clears the process cache)
- Produces: `api.permissions.feeder.CanManageFeeder(HasPerm)`, `perm = "manage_feeder"`
- Produces: `GET/POST /api/settings/mailboxes/`, `PATCH/DELETE /api/settings/mailboxes/<id>/`; a mailbox is returned as its fields plus `has_password`, `has_client_key`. `GET/PATCH /api/settings/feeder-options/` returns `{"options": [...]}` in the shape of the analysis options; `PATCH` takes `{key: value}`, `null` resets.

- [ ] **Step 1: Write the failing tests**

```python
def test_cert_is_refused_and_admin_is_not(self):      # every endpoint: CERT 403, Admin 200/201
def test_password_is_stored_as_a_secret_and_never_returned(self):
    r = self.post(password="s3cret"); self.assertNotIn("s3cret", r.content.decode())
    self.assertEqual(get_secret(secret_name(r.data["id"], "password")), "s3cret")
def test_changing_host_port_or_encryption_needs_the_password(self):   # 400, stored password unchanged
def test_deleting_a_mailbox_deletes_its_secrets(self):
def test_without_a_secret_store_saving_answers_503_and_creates_no_row(self):
def test_bad_values_are_refused(self):   # empty name/host/login, port 0 and 70000, duplicate name, CA that is not PEM
def test_options_default_bound_and_reset(self):   # 4 -> 400, 5 ok, null -> 10
def test_history_records_the_change_without_the_password(self):
```

- [ ] **Step 2: Run** `ww test backend --raw api.tests.test_mailboxes` — expected: fails to import.
- [ ] **Step 3: Implement.** Save row and secret in one `transaction.atomic()`; a `SecretStoreUnavailable` rolls the row back. PEM is checked with `ssl.create_default_context(cadata=…)` / `cryptography.x509.load_pem_x509_certificate`.
- [ ] **Step 4: Run** the same command plus `profiles` — expected: OK.
- [ ] **Step 5: Commit** `feat(api): store the feeder mailboxes and options`

### Task 2: Test a mailbox

**Files:**
- Create: `settings/mailbox_check.py`
- Modify: `api/views/mailboxes.py`, `api/urls.py`
- Test: `api/tests/test_mailbox_check.py`

**Interfaces:**
- Produces: `check_mailbox(*, host, port, encryption, login, password, folder, ca_cert="", client_cert="", client_key="", timeout=10) -> dict` returning `{"ok": bool, "step": "connect"|"login"|"folder"|"", "error": str}`; `error` is a fixed sentence per step, never server text or the password.
- Produces: `POST /api/settings/mailboxes/test/` with the form fields, or `{"id": n, …}` to use the stored password (same host/port/encryption rule).

- [ ] **Step 1: Write the failing tests** (patch `imaplib.IMAP4_SSL`): success opens the folder with `readonly=True` and calls no `fetch`, `store` or `search`; each failing step names itself and leaks nothing; a stored password is not used when the host differs; CERT gets 403.
- [ ] **Step 2: Run** `ww test backend --raw api.tests.test_mailbox_check` — expected: fails to import.
- [ ] **Step 3: Implement.** Client cert and key go through a `tempfile.NamedTemporaryFile` (mode 0600), deleted as soon as `load_cert_chain` returns.
- [ ] **Step 4: Run** — expected: OK.
- [ ] **Step 5: Commit** `feat(api): test a mailbox login without touching mail`

### Task 3: Config answer and token

**Files:**
- Modify: `api/views/config.py`, `settings/feeder.py`
- Create: `settings/management/commands/register_feeder_token.py`
- Test: `api/tests/test_config_feeder.py`, `settings/tests/test_register_feeder_token.py`

**Interfaces:**
- Produces: `settings.feeder.feeder_payload() -> dict`, merged into the `feeder` scope answer:
  `{"mail-connectors": {"imap": {name: c}, "imaps": {name: c}}, "timer-inbox-emails": int, "imap-idle": bool, "caps": {"max_attachment_bytes", "max_attachments", "max_total_bytes"}}`, `c` = `{"enable", "host", "port", "login", "password", "mailbox_to_monitor", "rootca_pem", "client_cert_pem", "client_key_pem"}`
- Produces: `manage.py register_feeder_token`: makes `os.environ["FEEDER_API_TOKEN"]` a non-expiring Knox token of `svc-feeder` (group `feeder`); idempotent; refuses a value under 32 characters; prints no token.

- [ ] **Step 1: Write the failing tests:** the registered env token gets 200 on `/api/config/feeder/` and the payload has the mailbox with its password; disabled mailboxes carry `enable: false`; a secret store error gives an error status, not an empty list; an admin's browser session token without the `feeder` group and a CERT user get 403; a second run creates no second token; empty env does nothing.
- [ ] **Step 2: Run** — expected: fails.
- [ ] **Step 3: Implement.** Knox: `digest=knox.crypto.hash_token(token)`, `token_key=token[:knox CONSTANTS.TOKEN_KEY_LENGTH]`, `expiry=None`.
- [ ] **Step 4: Run** — expected: OK.
- [ ] **Step 5: Commit** `feat(api): give the feeder its mailboxes and register its token`

### Task 4: Import an old config.json

**Files:**
- Create: `settings/management/commands/import_feeder_config.py`
- Test: `settings/tests/test_import_feeder_config.py`

**Interfaces:**
- Consumes: Task 1 model, options and `secret_name`.
- Produces: `manage.py import_feeder_config` reading the file on stdin. Imports mailboxes (name = connector key), `timer-inbox-emails`, `imap-idle`, `caps` (bytes to MB, clamped to bounds), and `mail.*` into `email.smtp` / `email.content` / `email.links` values the backend does not hold (field map: the inverse of the feeder's `_api_to_feeder_json`). Writes `SettingChange(key="feeder-import")` and does nothing when it exists. Skips the shipped sample entries (`host` `localhost`, password `imap_password`). A certificate path is named as "upload it on the page". Empty or missing input exits 0. Prints names only.

- [ ] **Step 1: Write the failing tests:** full import; second run changes nothing; an existing mailbox or SMTP value is kept; sample file imports nothing; no secret store → warns, imports nothing, records no marker; output holds no password; broken JSON warns and exits 0.
- [ ] **Step 2: Run** `ww test backend --raw settings.tests.test_import_feeder_config` — expected: fails.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** — expected: OK.
- [ ] **Step 5: Commit** `feat(settings): import an existing feeder config.json once`

Certificate files are not read by the command (ruling: the container cannot see them; it names the mailbox instead).

### Task 5: Feeder

**Files:**
- Modify: `email-feeder/main.py`, `classes/services/config_service.py`, `classes/services/mail_client_service.py`, `classes/services/mailbox_setup_service.py`, `classes/models/configs/internals/imap.py`, `classes/models/configs/main_config.py`
- Test: `email-feeder/tests/test_backend_config.py`

**Interfaces:**
- Consumes: Task 3 payload.
- Produces: `IMAPConfig.name: str = ""`, `rootca_pem`, `client_cert_pem`, `client_key_pem: str | None`; the four in `_CONNECTOR_FIELDS`.
- Produces: in API mode `_api_to_feeder_json(api)` takes everything from the answer (no local file); `load_config_from_api(backend_url, token, cache_path, retries=…)`.
- Produces: health `checks.imap.last_ok` keyed by mailbox name, and `checks.imap.errors: {name: error class}`.

- [ ] **Step 1: Write the failing tests:** API mode works with no `config.json`; a PEM CA is passed as `cadata`; a client cert leaves no file behind; a refetch that raises keeps the current mailboxes; a changed answer adds, removes and replaces mailboxes; zero mailboxes does not exit; a mailbox that failed to log in is retried at the next refetch; with `timer-inbox-emails` 3600 the wait refetches within 60 s (fake clock); no SMTP server sends no reply and logs one warning.
- [ ] **Step 2: Run** the feeder pytest command — expected: fails.
- [ ] **Step 3: Implement.** The wait is split into slices of at most 60 s; after each, refetch with `retries=1` and stop waiting when the config differs. The SIGHUP reload body becomes the one `apply(new_config)` both use; it also rebuilds the MinIO and reply services when their blocks change.
- [ ] **Step 4: Run** the whole feeder suite — expected: all pass.
- [ ] **Step 5: Commit** `feat(feeder): take its whole configuration from the backend`

### Task 6: Deployment

**Files:**
- Modify: `deployment/scripts/gen-service-secrets.sh`, `scripts/init.sh`, `scripts/check-mounts.sh`, `scripts/check-profiles.sh`, `scripts/deploy.sh`, `scripts/demo.sh`, `deployment/Makefile`, `deployment/docker-compose.yml`, `deployment/compose_apps.yaml`, `deployment/.env.example`
- Test: `deployment/scripts/tests/` (the existing runner there)

- [ ] **Step 1: Write the failing tests:** `gen-service-secrets.sh` fills an empty `FEEDER_API_TOKEN` and keeps a set one; `docker compose config --services` with `COMPOSE_PROFILES=` lists `feeder`; the feeder service mounts no `config.json`.
- [ ] **Step 2: Run** — expected: fails.
- [ ] **Step 3: Implement.** `make up` runs `gen-service-secrets.sh` and `new-env.sh --keys` (a secret store key is needed to save passwords; only when `VAULT_ADDR` is unset) before starting, then after migrate `register_feeder_token` and `import_feeder_config < ../email-feeder/config.json` (when the file exists). Same in `deploy.sh` with `run --rm -T`. Compose: feeder loses its profile and the `config.json` mount, gets `BACKEND_URL: "${BACKEND_URL:-http://suspicious:9020}"` and a writable place for its cache. `init.sh` no longer seeds `config.json`; `demo.sh` keeps copying its example and imports it.
- [ ] **Step 4: Run** the script tests, then `make -n up` — expected: pass.
- [ ] **Step 5: Commit** `feat(deploy): start the feeder with the stack, token included`

### Task 7: Page

**Files:**
- Create: `suspicious-ui/src/features/settings/components/FeederConfigPanel.tsx`, `__tests__/FeederConfigPanel.test.tsx`
- Modify: `features/settings/api.ts`, `components/FeederPanel.tsx`, `components/sections.tsx` (subtitle), `api/permissions.ts`

**Interfaces:**
- Consumes: Tasks 1 and 2 endpoints.
- Produces: `FeederConfigPanel`, rendered by `FeederPanel` only when `can(permissions, "manage_feeder")`.

- [ ] **Step 1: Write the failing tests:** a CERT user sees the switch and no mailbox list, and no config request is made; the list shows name, server, folder, on, last check by name; add and edit send the fields, an untouched password is not sent; changing the host asks for the password; Test shows the failing step; delete asks first; `none` shows the clear-text warning; options save and reset.
- [ ] **Step 2: Run** `ww test frontend --raw FeederConfigPanel` — expected: fails.
- [ ] **Step 3: Implement**, following `BrandingPanel.tsx` and `AnalysisOptionsPanel.tsx`.
- [ ] **Step 4: Run** the frontend suite, lint and build — expected: pass, 0 lint errors.
- [ ] **Step 5: Commit** `feat(ui): configure the feeder on the Settings page`

### Task 8: Docs and dev check

**Files:**
- Modify: `CONFIG.md`, `CHANGELOG.md`, `email-feeder/README.md`, `deployment/README.md`, `docs/testing/browser-checks/README.md`
- Create: `docs/testing/browser-checks/feeder-mailboxes.md`

- [ ] **Step 1:** Write the docs: upgrade notes (token, import, certificates to upload, CERT no longer configures, Helm keeps `config.json`).
- [ ] **Step 2:** Against a throwaway GreenMail container, run one mailbox added through the API: test says ok, a sent made-up mail becomes a case.
- [ ] **Step 3: Commit** `docs: feeder configuration on the Settings page`
