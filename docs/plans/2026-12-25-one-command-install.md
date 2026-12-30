# One-command install: plan

Spec: docs/specs/2026-12-25-one-command-install-design.md

1. **Settings without a file.** `suspicious/defaults.json` in the image; `load_settings()` returns
   defaults, overlaid by the environment, overlaid by `settings.json` when it holds anything.
   Environment: `DJANGO_SECRET_KEY`, `MYSQL_USER/PASSWORD/DATABASE`, `MINIO_ROOT_USER/PASSWORD`, `DOMAIN_CORP`.
2. **Seeding does not undo the web interface.** `seed_config` overwrites only sections that the file gives;
   sections that come from defaults are created when missing.
3. **`make init`** generates `.env` with random passwords (only in an `.env` it just created), writes an empty
   `settings.json` placeholder (Compose needs the file to mount), and exits non-zero on a missing program.
4. **`make up`** waits for the web service, runs migrations and seeds; touches Vault only when `VAULT_ADDR` is set.
5. **Docs**, then a fresh install in a throwaway copy, with its own project name, network and ports.

Review focus: an existing install must read exactly the same values as before; no existing password is replaced;
a second `make up` keeps what was saved in the web interface.
