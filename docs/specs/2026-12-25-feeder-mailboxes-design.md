# Feeder mailboxes on the Settings page: design

Part 4a of "no configuration file to edit". Parts 4b (outgoing mail) and 4c (LDAP, OIDC) follow.
Storage stays in `.env`.

## Intent

After `make init`, `make up` and `make createsuperuser`, a CERT or Admin user adds a mailbox in the web
interface and mail starts to be collected. No file is edited, no token is copied, nothing is restarted.

## Not in scope

SMTP, mail texts and sign-in settings; mail protocols other than IMAP; client certificates on the page
(they stay a `config.json` option); the feeder's caps and timers on the page.

## Approaches

| | How | Trade-off |
|---|---|---|
| **A (chosen)** | The backend stores the mailboxes; the feeder fetches them | Builds on the existing config API and secret store. A change waits for the next fetch |
| B | The page writes the feeder's `config.json` | Small, but the backend writes another service's file and passwords sit in plain text |
| C | The backend reads the mailboxes, no feeder | One service fewer, but all mail handling is rewritten and hostile mail is opened inside the main application |

## Backend

- New model `settings.Mailbox`: name (unique), enabled, host, port, encryption (`tls` or `none`), login,
  folder (default `INBOX`), CA certificate (PEM text, optional), created and changed times.
- The password goes to the secret store under `integrations.mailbox.<id>.password` (that prefix is
  already writable by the shipped Vault policy). It is write-only on the page. Deleting a mailbox deletes it.
- Changing host, port or encryption requires typing the password again, so a stored password can never
  be sent to a new server.
- `GET/POST /api/settings/mailboxes/`, `PATCH/DELETE /api/settings/mailboxes/<id>/`, permissions
  `IsAuthenticated, IsAdminOrCERT`. Each change is recorded in `SettingChange`, without the password.
- `POST /api/settings/mailboxes/test/`: connects, logs in and opens the folder read-only, with a short
  timeout. It takes the form values, or a saved mailbox's id to use its stored password (same rule as
  above). It reads and changes no mail. The answer says which step failed, never the password.
- Without a secret store the page says so and saving is refused.
- `GET /api/config/feeder/` also returns the enabled mailboxes, passwords included, in the feeder's
  `mail-connectors` shape.

## Token

`gen-service-secrets.sh` fills `FEEDER_API_TOKEN` in `deployment/.env` when it is empty (new and existing
installs; `make up` and `make deploy` run it). The backend registers that value at start as the token of
the `svc-feeder` account, replacing an older one. A token already in `.env` is kept.

## Feeder

- With a backend address and token, it fetches its settings every 60 s and applies what changed, reusing
  the reload that SIGHUP triggers today. No restart.
- Mailboxes: if the backend has at least one mailbox on the page (enabled or not), those are used and
  `config.json`'s are ignored; otherwise `config.json`'s are used.
- Other settings: a value the backend holds wins; where it holds nothing, the `config.json` value stays.
  Today the backend's blocks replace the local ones whole, which would wipe a working SMTP setup on an
  install that has just been given a token.
- It no longer exits when it has no mailbox, or when none can be reached: it waits and tries again.
- It starts without a `config.json`.
- Its health answer lists, per mailbox name, the last successful check and the last error class.

## Compose

The feeder leaves the `feeder` profile and always starts; idle, it only asks the backend for changes.
`COMPOSE_PROFILES` entries naming `feeder` stay harmless.

## Page

Under the existing Email feeder section:

```
Mailboxes                                               [Add mailbox]
Name       Server                  Folder   On    Last check
phishing   imap.corp.example:993   INBOX    [x]   OK, 1 min ago   [Test] [Edit] [Delete]
```

The add and edit form has the fields above and a Test button that works before saving. With no mailbox it
says that mail is not being collected, or that `config.json` mailboxes are in use when the feeder reports
some. `none` encryption shows a warning that the password travels in clear.

## Failure behaviour

| Case | Behaviour |
|---|---|
| Backend unreachable | Feeder keeps the settings it has |
| Secret store unreadable | The config answer is an error; the feeder keeps what it has rather than dropping mailboxes |
| One mailbox fails to log in | The others run; its error shows in the list; retried at the next cycle |
| Feeder down | The list shows "unknown" for the last check |

## Checks

Backend tests for permissions, the password rules and the config answer; feeder tests for the merge
rules, the periodic reload and the start with nothing configured; frontend tests for the panel; a browser
check file; one run on the dev stack against a test mail server.
