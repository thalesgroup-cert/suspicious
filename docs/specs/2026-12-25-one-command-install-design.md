# Install without editing files (part 1 of 4)

## Intent

A new install is `make init`, `make up`, `make createsuperuser`, then everything else in the web interface.
No configuration file is created or edited by hand, and there is no `.env` to look after.

Later parts, each with its own design: analysis settings in the Settings page, mail and branding images in the
object store (instead of base64), then platform settings (LDAP, OIDC, SMTP, storage, branding).

## Approaches considered

| Approach | Trade-off |
|---|---|
| Vault set up automatically, unlock keys shown once | Stronger storage, but keys to keep and to type after every restart |
| **No Vault by default: secrets encrypted in the database (chosen)** | Already supported; nothing to unlock. The master key and the database sit on the same server |
| Keep `.env` and generate it | Smallest change, but the user asked for no `.env` |

## Design

- **Defaults live in the repository.** Every Compose variable that is not a password gets a default in the
  Compose files (versions, paths, network name, domain, profiles).
- **Passwords are generated.** `make init` writes them once into `deployment/secrets/` (git-ignored, readable by
  the owner only), including `SECRETS_MASTER_KEY`. Re-running `init` never replaces an existing value. The
  Makefile passes them to Compose. Nobody opens these files.
- **`make init`** also does what it does today (folders, certificates, network, Cortex config) and no longer
  asks for any edit. It stops with a clear message, and a non-zero exit, when a required program is missing.
- **`settings.json` and the feeder's `config.json`** are still generated from the samples in this part, with
  working values and the generated secrets. They stop being something to edit once parts 2 to 4 land.
- **`make up`** starts the services, waits for health, runs the database migrations and loads the default
  settings. Running it again changes nothing that was set in the web interface.
- **Core services only.** Cortex, search, ChromaDB, AI and the mail feeder stay off until enabled. Until an
  analysis engine is enabled, the web interface already says that nothing is analyzed.
- **`make createsuperuser`** is unchanged.
- **Vault is optional.** `make up` touches Vault only when the install already uses it.
- **Existing installs keep working.** When `deployment/.env` exists it is used as today and wins over the
  defaults; nothing is moved or rewritten.

## Not in this part

- New screens in the web interface.
- Enabling optional services from the web interface.
- A plain `docker compose up -d` without `make`.

## What this costs

Without Vault, whoever can read the server's disk can read the master key and therefore the stored secrets.
Production installs that need more keep Vault (`VAULT.md`), which is unchanged.

## Done when

On a machine with Docker and nothing else configured: clone, run the three commands, sign in at the web
address, and save a connector secret on the Settings page. Then `make down && make up` keeps the account, the
settings and the secret.
