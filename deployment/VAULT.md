# Vault & Runtime Config Runbook

Suspicious splits its configuration into three tiers. Knowing which tier owns a
value tells you where to change it and how it is loaded at boot.

| Tier | Holds | Source of truth | Loaded by |
|------|-------|-----------------|-----------|
| **Bootstrap** | Ports, image versions, network, Vault AppRole IDs, DB/MinIO bootstrap creds | `deployment/.env` | Docker Compose |
| **Secrets** | API keys, passwords, the Django secret key | HashiCorp Vault (KV v2 at `suspicious/<dotted-key>`, field `value`) | `suspicious.secrets.get_secret` via AppRole |
| **Runtime config** | Non-secret application settings (branding, integrations URLs, analyzer names, email content, …) | Database (`settings.RuntimeConfig`), seeded from `settings.json` | `settings.config.get_config` / `get_section` |

`settings.json` remains the **dev/CI fallback** for both secrets and runtime
config. When `VAULT_ADDR` is unset, secrets are read straight from
`settings.json`; when the DB has not been seeded, runtime config falls back to
`settings.json` too. No Vault server or DB seed is required to run the tests.

---

## The secret map

These thirteen boot-time keys are stored in Vault and overlaid onto the matching
`settings.json` paths at boot when `VAULT_ADDR` is set. Each lives at KV v2 path
`suspicious/<dotted-key>` with a single field, `value`.

| Vault path (`suspicious/…`) | settings.json path | Required |
|---|---|---|
| `app.secret_key` | `app.secret_key` | yes |
| `database.password` | `database.password` | yes |
| `integrations.cortex.api_key` | `integrations.cortex.api_key` | yes |
| `integrations.cortex.webhook_secret` | `integrations.cortex.webhook_secret` | yes |
| `storage.s3.secret_key` | `storage.s3.secret_key` | yes |
| `storage.gcs.service_account_json` | `storage.gcs.service_account_json` | optional (only with `storage.gcs.credentials: service_account`) |
| `integrations.thehive.api_key` | `integrations.thehive.api_key` | optional |
| `integrations.misp.instances.primary.api_key` | `integrations.misp.instances.primary.api_key` | optional |
| `integrations.misp.instances.secondary.api_key` | `integrations.misp.instances.secondary.api_key` | optional |
| `integrations.watcher.api_key` | `integrations.watcher.api_key` | optional |
| `authentication.ldap.bind_password` | `authentication.ldap.bind_password` | optional |
| `authentication.oidc.client_secret` | `authentication.oidc.client_secret` | optional |
| `email.smtp.password` | `email.smtp.password` | optional |

A bind password or client secret saved on Settings > Sign-in is written to `integrations.ldap.bind_password`
or `integrations.oidc.client_secret`, with the same rule as below.

A password saved on Settings > Outgoing mail is written to `integrations.smtp.password`. It then wins over
`email.smtp.password` for the server it was typed for, so rotate it on the page (or at that path).

Optional secrets that are not set are written empty by the seeder.

Connector secrets set through the Settings UI or seeded from `settings.json` at
boot are **not** limited to this list: every `secret` field of a connector is
stored at `suspicious/integrations.<connector>.<field>` and overlaid the same
way. That covers `integrations.ai_model.token` and `imap_password`,
`integrations.ai_narration.*_api_key`, `integrations.xsoar.api_key`,
`integrations.elastic_siem.api_key` and `integrations.case_search.password`.
`seed-vault-secrets` does not write them; see
[Editing connector secrets from the UI](#editing-connector-secrets-from-the-ui).

`AI_INFERENCE_TOKEN` (the `ai_inference` server's `/v2` bearer token) is not a
Vault secret. It is a value in `deployment/.env` that you create by hand
(`openssl rand -hex 24`): `make init`, `gen-service-secrets.sh` and
`seed-vault-secrets` do not generate it. Its counterpart on the Django side,
`integrations.ai_model.token`, is the connector secret above and must be equal.

---

## Production bring-up order

Run from `deployment/`. Vault uses file storage and starts **sealed** on every
boot, so the unseal step is mandatory.

1. **`make init`** — network, TLS certs, config files (creates `settings.json`
   from the sample if absent).
2. **`make up`** — start the stack (including the Vault container). The Vault
   listener uses TLS: `scripts/gen-vault-tls.sh` (run by `make up`,
   `make redeploy` and `make deploy`, idempotent) creates a Vault-only CA and a
   server certificate with SANs `vault`, `localhost`, `127.0.0.1` in
   `vault/tls/` (server key, mounted into Vault only) and `vault/ca/ca.pem`
   (public, mounted into the app containers as `VAULT_CACERT`). `VAULT_ADDR`
   must be `https://vault:8200`; an existing `.env` with `http://` is switched
   for you (backup `.env.bak-vault-tls`).

   A custom `VAULT_PATH` is read from the shell or from `.env`, as Compose reads
   it: `export `, quotes, an inline ` # comment`, a leading `~` and `${HOME}`
   are handled; a path using any other variable is refused, so write it out.

   On an upgrade, a Vault container still serving plain HTTP is recreated
   wherever `scripts/unseal-vault.sh` runs (`make up`, `make deploy`,
   `make redeploy`, `make unseal`), and then unsealed; it restarts sealed, so
   have the unseal keys ready. Without a terminal and a keys file (CI, cron)
   it is left as is with a warning, unless `vault/config.hcl` has a `seal`
   stanza: run `make unseal` from a terminal to recreate and unseal it. A Vault
   that already serves TLS is not restarted.

   To rotate: `VAULT_TLS_FORCE=1 bash scripts/gen-vault-tls.sh`, then restart
   and unseal Vault. The new files are written beside the old ones and renamed
   into place once all are ready, so a run that fails before that keeps the old
   pair. A Vault behind your own CA: put that CA in `vault/ca/ca.pem` and your
   certificate and key in `vault/tls/` as `vault.pem` / `vault.key` (readable
   by uid 100).
3. **Initialise + unseal Vault** (first boot only initialises). Vault runs as a
   Compose service, so run its CLI inside the container:
   ```bash
   docker compose --env-file .env exec vault vault operator init    # record the unseal keys + root token SECURELY
   ```
   Record the unseal keys and root token **off the host** (password manager,
   split between operators). Vault comes up **sealed** on every restart, and
   `make unseal` asks for the keys at a hidden prompt, one per line, until it
   opens; nothing is written to disk and no key reaches a command line or log.
   `make up` and `make deploy` run it too: from a terminal they prompt, without
   one (CI, cron) they leave Vault sealed and say so, so run `make unseal` once
   from a terminal. A Vault not initialised yet is not prompted for: they print
   the `operator init` command above and carry on. Without the Makefile:
   `docker compose --env-file .env exec vault vault operator unseal`.

   > **Production: use auto-unseal.** Shamir keys typed by an operator mean a
   > restart needs a person. For unattended restarts add a `seal` stanza to
   > `vault/config.hcl` backed by a cloud KMS, an HSM or a transit seal (a second
   > Vault on another host, the usual on-prem route); see HashiCorp's seal
   > documentation for the providers and for which are available in your Vault
   > edition. Vault is then unsealed by that service, `make unseal` is not needed,
   > and `operator init` gives you recovery keys instead of unseal keys (they
   > cannot unseal Vault if the seal service is lost, so keep them off the host
   > too). Moving an existing Vault from Shamir to auto-unseal is a seal
   > migration, not a config edit; follow the migration steps in that documentation.
   >
   > **Legacy:** a keys file at `vault/unseal.keys` (or `VAULT_UNSEAL_KEYS_FILE`,
   > one key per line) is still honoured and the script warns when it uses it.
   > Anyone who can read that file can unseal Vault; delete it once you move to
   > the prompt or auto-unseal.
4. **Export the root token** for the provisioning + seeding steps (the `make`
   targets run the vault CLI inside the container for you, so only the token is
   needed on the host):
   ```bash
   export VAULT_TOKEN=<root-token>
   ```
5. **`make provision-vault`** — enables KV v2 + AppRole, writes the
   `suspicious-read` policy, and appends `VAULT_ROLE_ID` / `VAULT_SECRET_ID` to
   `deployment/.env` (the app authenticates with these, not the root token).
6. **Export the secret values and seed them:**
   ```bash
   export SECRET_KEY=...            # required
   export DB_PASSWORD=...           # required
   export CORTEX_API_KEY=...        # required
   export CORTEX_WEBHOOK_SECRET=... # required
   export S3_SECRET_KEY=...         # required
   # optional — export only those you use:
   export THEHIVE_API_KEY=... MISP_PRIMARY_API_KEY=... MISP_SECONDARY_API_KEY=...
   export WATCHER_API_KEY=... LDAP_BIND_PASSWORD=... OIDC_CLIENT_SECRET=... SMTP_PASSWORD=...
   make seed-vault-secrets
   ```
   Values come from the environment only — never from a committed file.
7. **`make deploy`** — runs migrations and `seed_config` (loads non-secret
   runtime config from `settings.json` into `settings.RuntimeConfig`). After
   this, edit runtime config in the Django admin rather than in `settings.json`.

The app now reads secrets from Vault via the AppRole and runtime config from the
DB. Restarting the stack later requires only re-unsealing Vault (step 3).

---

## Editing connector secrets from the UI

Admins can set/rotate connector secrets (`integrations.*` — cortex, thehive,
misp, watcher, ai_model, and the other connectors) from the Settings UI, which writes straight to Vault.
`make provision-vault` already grants this — the `suspicious-read` policy it
writes includes scoped create/update on the integration secret paths:

```hcl
path "suspicious/data/integrations.*" {
  capabilities = ["create", "update", "read"]
}
```

**Existing deployment provisioned before this fix:** the older policy used
`suspicious/data/integrations/*`, which does not match the dotted secret names
and made every UI save fail with `502 ... (Forbidden)`. Rewrite only the policy;
do **not** re-run `make provision-vault`, which also issues a new AppRole
`secret_id`. With a Vault token that may write policies (`VAULT_TOKEN` exported):

```bash
cd deployment
docker compose --env-file .env exec -T \
  -e VAULT_TOKEN -e VAULT_ADDR=https://127.0.0.1:8200 -e VAULT_CACERT=/vault/ca/ca.pem \
  vault vault policy write suspicious-read - <<'POLICY'
path "suspicious/data/*"     { capabilities = ["read"] }
path "suspicious/metadata/*" { capabilities = ["read", "list"] }
path "suspicious/data/integrations.*" { capabilities = ["create", "update", "read"] }
POLICY
```

A policy change applies to new tokens: the app's AppRole token lives up to an hour
(`token_ttl=1h`), so recreate `suspicious` and `suspicious_celery`, or wait.

Everything else stays read-only. If you tightened the policy by hand and removed
this stanza, the UI feature stops working as follows:

- **`create`/`update` missing** → UI save returns **502 secret store write
  failed** (Vault rejects the write).
- **No Vault at all** (`VAULT_ADDR` unset, e.g. local dev) → UI save returns
  **409 secret store not configured**; set these secrets in `settings.json` as
  before.

Boot-critical secrets (`app.secret_key`, `database.password`) and non-connector
sections (s3) are **not** editable from the UI by design —
they stay Vault/ops-only.

### Auto-seeding connector secrets from settings.json

You can also just set connector secrets in `settings.json` and let the app
migrate them into Vault on boot. On startup, when Vault is configured and
reachable, the app copies every `integrations.<connector>.<field>` secret that
is present in `settings.json` **but missing (or empty) in Vault** into Vault —
**seed-if-missing**, so a value already in Vault (including one set from the UI)
is never overwritten. It no-ops when `VAULT_ADDR` is unset or Vault is
unreachable/sealed.

This is scoped to connector secrets only — the one path the app's read-mostly
AppRole may write. Boot-critical and other secrets still come from
`make seed-vault-secrets`. Once a secret is in Vault, Vault is the source of
truth; you can then blank it in `settings.json`.

The **read** path mirrors this: `get_section` resolves each secret leaf from
Vault first and falls back to the `settings.json` value when Vault is unset or
has no (non-empty) value for the key. So a connector secret resolves whether it
lives in Vault, in `settings.json`, or both — even before the boot seed has run.
Boot-critical secrets (`app.secret_key`, `database.password`) are read via
`get_secret(fail_fast=True)` directly and do **not** take this fallback, so a
schema-dummy in `settings.json` can never silently stand in for them.

---

## Dev / CI path

Leave **`VAULT_ADDR` unset**. No Vault and no DB seed are needed:

- Secrets fall back to `settings.json` (or `settings.ci.json` under the test
  settings).
- Runtime config falls back to `settings.json`.

This is exactly how the unit test suite runs.

---

## Schema caveat: keep dummy secrets in `settings.json`

`suspicious.config_schema.validate_config` runs at boot against `settings.json`
and **requires** `app.secret_key` and `database.password` to be present and
non-trivial — even when the real values come from Vault. The schema cannot tell
that Vault will supply them, so `settings.json` must keep schema-valid dummies:

- **`app.secret_key`** — a string that is either ≥ 50 characters **or** contains
  no placeholder sentinel (`changeme`, `placeholder`, `secret`,
  `django-insecure`). A 50+ character non-sentinel dummy passes.
- **`database.password`** — any non-empty string.

When `VAULT_ADDR` is set, these dummies are ignored at runtime: the real
`app.secret_key` and `database.password` are pulled from Vault and overlaid
before Django uses them. The dummies exist solely to satisfy the boot-time
schema check.

The operator's real `settings.json` is **gitignored**; blank the other secret
fields there and provision them in Vault.

---

## Secret rotation

Out of scope for now. Vault makes rotation possible (re-`put` a key, restart the
app to pick up the new value), but automated rotation / lease renewal wiring is
a follow-up. Today, rotating a secret means: update the value in Vault, then
restart the app containers so they re-read it at boot.
