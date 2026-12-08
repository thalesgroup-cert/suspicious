# Try it with sample mails

A running stack with an empty case list tells a new reader nothing. `load_demo_mails` submits six example mails, as
if a user had uploaded them, so a verdict, an explanation and the signals show up within a few minutes.

The mails are fictional ("Meridian Group") and use only reserved domains (`.example`, `.test`), so nothing in them
resolves and nothing real is contacted. The attachment of the invoice mail is a 131-byte harmless stub that only
starts with the `MZ` marker of a Windows program.

## From a fresh checkout: `make demo`

```bash
cd deployment
make demo
```

One command, plain HTTP on `localhost`, no Vault and no Traefik. It copies the Meridian example config files to
their git-ignored places (never overwriting one that exists), runs `init` (building the Cortex truststore in a
container when the host has no `keytool`), creates the Docker network, builds and starts the services a demo
needs, waits for `/api/health/`, migrates, seeds the runtime config, creates an administrator
(`elena.voss@meridian.example`; a random password is printed once, or set `DEMO_PASSWORD`) and loads the sample
mails. Every stage is skipped when it is already done, so it can be run again.

Needs Docker with Compose v2, outbound internet (Cortex catalogs, base images) and room for the images. The AI
vote is off in the example config, so without it most mails settle at "Inconclusive": the signals and findings
are what the demo shows.

For a stack that is already up, `DEMO_SKIP_UP=1 make demo` only waits for the API, creates the administrator if
needed and loads the mails. It is not a production installer: use `make install`.

## Run only the loader

On a stack that is up, with a superuser:

```bash
cd deployment
docker compose exec suspicious python manage.py load_demo_mails
# or as a given reporter:
docker compose exec suspicious python manage.py load_demo_mails --user someone@your-domain.example
# the list only:
docker compose exec suspicious python manage.py load_demo_mails --list
```

Each mail goes through the same endpoint as a web upload (`POST /api/submit/file/`), as the chosen user (default:
the first superuser). Every mail has a fixed reference (`demo-<file name>`), so running the command again reuses the
cases and creates nothing new. Open **Investigations** and wait for the cases to leave "Analysing".

## What each mail shows

| File | What it is | What to look at |
|---|---|---|
| `01-password-expiry-phish` | Fake "password expires" notice from a look-alike domain, `Reply-To` on another domain | Verdict explanation; the signals note "Replies go to ... not to the sender's domain" |
| `02-invoice-double-extension` | "Overdue invoice" with an attachment named `.pdf.exe` | The `double_extension` finding of the [attachment checks](../operations/attachment-checks.md) connector, which is off by default: switch it on to see it |
| `03-ceo-fraud-display-name` | Gift-card request in the CEO's name from an outside address, `Reply-To` elsewhere | The reply-to note; the AI verdict |
| `04-shared-document-hidden-text` | "A document was shared" with a short-link URL and text hidden in white 1 px type | The link; the AI verdict |
| `05-monthly-newsletter` | Internal newsletter with `List-Unsubscribe` | A legitimate bulk mail, for contrast (it settled at Inconclusive on the dev stack) |
| `06-meeting-invite` | Ordinary colleague mail | A clean mail, for contrast |

Every mail carries an `Authentication-Results` header from `mx.meridian.example`. The header signals show it as
"not verified" until that name is listed in `scoring.trusted_authserv_ids`, which is how the real thing behaves with
an unknown mail server.

On the dev stack (`ai_model` on, no external analyzers can reach these domains) the password phish and the
invoice came out Dangerous, the CEO fraud and the shared document Suspicious, the meeting
invite Safe. With `ai_model` off, most mails settle at "Inconclusive". The six mails are a starting point to explore, not a benchmark.

## Remove them

The demo cases are ordinary cases with an external reference starting with `demo-`. Delete them from the admin
site or the case list like any other.
