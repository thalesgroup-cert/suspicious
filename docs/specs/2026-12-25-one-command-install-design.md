# Install without editing files (part 1 of 4)

## Intent

A new install is `make init`, `make up`, `make createsuperuser`, then everything else in the web interface.
No configuration file is edited by hand. `.env` stays for versions, paths and passwords, and is generated.
`settings.json` is no longer needed.

Later parts, each with its own design: analysis settings in the Settings page, mail and branding images in the
object store (instead of base64), then platform settings (LDAP, OIDC, SMTP, storage, branding).

## Approaches considered

| Approach | Trade-off |
|---|---|
| Vault set up automatically, unlock keys shown once | Stronger storage, but keys to keep and to type after every restart |
| **No Vault by default: secrets encrypted in the database (chosen)** | Already supported; nothing to unlock. The master key and the database sit on the same server |
| Generate `settings.json` in `make init` | Small, but the file stays and drifts from what the web interface shows |
| **Defaults in the code, `.env` for what differs per machine (chosen)** | The application must read passwords and the domain from the environment |

## Design

- **`.env` is generated.** `make init` creates it from `.env.example` with working values and random passwords,
  including `SECRETS_MASTER_KEY`, readable by the owner only. Running `init` again never replaces a value.
- **The application ships its defaults.** A defaults file in the image replaces the need for `settings.json`.
  Passwords, keys and the domain come from the environment, filled from `.env`.
- **`settings.json` becomes optional.** When one exists it overrides the defaults, value by value, so existing
  installs behave as today. A new install has none, and Compose no longer requires the file.
- **The mail feeder** gets the same treatment: built-in defaults, passwords from the environment, and its
  `config.json` optional.
- **`make init`** also does what it does today (folders, certificates, network, Cortex config) and asks for no
  edit. It stops with a clear message, and a non-zero exit, when a required program is missing.
- **`make up`** starts the services, waits for health, runs the database migrations and loads the default
  settings. Running it again changes nothing that was set in the web interface.
- **Core services only.** Cortex, search, ChromaDB, AI and the mail feeder stay off until enabled. Until an
  analysis engine is enabled, the web interface already says that nothing is analyzed.
- **`make createsuperuser`** is unchanged.
- **Vault is optional.** `make up` touches Vault only when the install already uses it.
- **Existing installs keep working.** Their `.env`, `settings.json` and Vault are used as today; nothing is
  moved or rewritten.

## Not in this part

- New screens in the web interface.
- Enabling optional services from the web interface.
- A plain `docker compose up -d` without `make`.
- LDAP, OIDC and SMTP screens (part 4). On a new install they are off until then; an optional `settings.json`
  can still set them.

## What this costs

Without Vault, whoever can read the server's disk can read the master key and therefore the stored secrets.
Production installs that need more keep Vault (`VAULT.md`), which is unchanged.

## Done when

On a machine with Docker and nothing else configured: clone, run the three commands, sign in at the web
address, and save a connector secret on the Settings page. Then `make down && make up` keeps the account, the
settings and the secret.
