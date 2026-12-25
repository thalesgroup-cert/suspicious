# Feeder configuration on the Settings page: design

Part 4a of "no configuration file to edit". Parts 4b (outgoing mail) and 4c (LDAP, OIDC) follow.
Storage stays in `.env`.

## Intent

After `make init`, `make up` and `make createsuperuser`, an Admin adds a mailbox in the web interface and
mail starts to be collected. No file is edited, no token is copied, nothing is restarted. The feeder's
`config.json` is no longer used.

## Not in scope

The pages for SMTP, mail texts (outgoing mail, next) and sign-in; mail protocols other than IMAP; the
feeder's working folder, a path inside its container, which stays fixed.

## Approaches

| | How | Trade-off |
|---|---|---|
| **A (chosen)** | The backend stores the mailboxes; the feeder fetches them | Builds on the existing config API and secret store. A change waits for the next fetch |
| B | The page writes the feeder's `config.json` | Small, but the backend writes another service's file and passwords sit in plain text |
| C | The backend reads the mailboxes, no feeder | One service fewer, but all mail handling is rewritten and hostile mail is opened inside the main application |

## Who may do what

| | CERT | Admin, super admin |
|---|---|---|
| See and use the feeder's on/off switch and status | yes | yes |
| See or change its configuration | no | yes |

A new permission `manage_feeder`, held by the `Admin` role only (a superuser has every permission), guards
every configuration endpoint. The page does not render the configuration for anyone else.

## Backend

- New model `settings.Mailbox`: name (unique), enabled, host, port, encryption (`tls` or `none`), login,
  folder (default `INBOX`), CA certificate and client certificate (PEM text, optional), created and changed
  times. The client key goes to the secret store like the password.
- Feeder options, as runtime settings with defaults and bounds: check interval (10 s, 5 to 3600), IMAP IDLE
  (on), largest attachment (25 MiB, 1 to 100), attachments per mail (50, 1 to 500), largest total per mail
  (50 MiB, 1 to 500).
- The password goes to the secret store under `integrations.mailbox.<id>.password` (that prefix is
  already writable by the shipped Vault policy). It is write-only on the page. Deleting a mailbox deletes it.
- Changing host, port or encryption requires typing the password again, so a stored password can never
  be sent to a new server.
- `GET/POST /api/settings/mailboxes/`, `PATCH/DELETE /api/settings/mailboxes/<id>/`, and
  `GET/PATCH /api/settings/feeder-options/`, permission `manage_feeder`. Each change is recorded in `SettingChange`, without the password.
- `POST /api/settings/mailboxes/test/`: connects, logs in and opens the folder read-only, with a short
  timeout. It takes the form values, or a saved mailbox's id to use its stored password (same rule as
  above). It reads and changes no mail. The answer says which step failed, never the password.
- Without a secret store the page says so and saving is refused.
- `GET /api/config/feeder/` also returns the enabled mailboxes (passwords and keys included) and the
  options. The feeder keeps client certificates and keys in memory or in owner-only temporary files.

## Existing `config.json`

`make up` and `make deploy` run `import_feeder_config`, which reads the file from the host on standard
input (the backend container does not mount it). Once, and never over a value already saved:
mailboxes with their passwords, the options, and the SMTP and mail text values the backend does not hold.
Certificate files named there are read from the host's certificate folder when they are there; otherwise
the command names the mailbox so its certificate can be uploaded. It prints names, never values. Helm and
external charts must run it by hand. After the import the feeder ignores the file.

## Token

`gen-service-secrets.sh` fills `FEEDER_API_TOKEN` in `deployment/.env` when it is empty (new and existing
installs; `make up` and `make deploy` run it). The backend registers that value at start as the token of
the `svc-feeder` account, replacing an older one. A token already in `.env` is kept.

## Feeder

- With a backend address and token, it fetches its settings every 60 s and applies what changed, reusing
  the reload that SIGHUP triggers today. No restart.
- Everything comes from the backend. `BACKEND_URL` and `FEEDER_API_TOKEN` are the only things it needs.
  It keeps its owner-only copy of the last answer for when the backend is down.
- With no SMTP server set, it sends no reply mail and says so once in its log.
- It no longer exits when it has no mailbox, or when none can be reached: it waits and tries again.
- Its health answer lists, per mailbox name, the last successful check and the last error class.

## Compose

The feeder leaves the `feeder` profile and always starts; idle, it only asks the backend for changes.
`COMPOSE_PROFILES` entries naming `feeder` stay harmless. The `config.json` mount is removed.

## Page

In the existing Email feeder section, under the on/off switch, for Admins only:

```
Mailboxes                                               [Add mailbox]
Name       Server                  Folder   On    Last check
phishing   imap.corp.example:993   INBOX    [x]   OK, 1 min ago   [Test] [Edit] [Delete]
```

The add and edit form has the fields above and a Test button that works before saving. With no mailbox it
says that mail is not being collected. Below the list, the options with their defaults and a reset. `none` encryption shows a warning that the password travels in clear.

## Failure behaviour

| Case | Behaviour |
|---|---|
| Backend unreachable | Feeder keeps the settings it has |
| Secret store unreadable | The config answer is an error; the feeder keeps what it has rather than dropping mailboxes |
| One mailbox fails to log in | The others run; its error shows in the list; retried at the next cycle |
| Feeder down | The list shows "unknown" for the last check |

## Checks

Backend tests for permissions (CERT refused), the password rules, the config answer and the import; feeder
tests for the periodic reload and the start with nothing configured; frontend tests for the panel; a browser
check file; one run on the dev stack against a test mail server.
