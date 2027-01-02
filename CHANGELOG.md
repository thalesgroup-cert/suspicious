# Changelog

All notable changes to Suspicious are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [2.0.0] - UNRELEASED

### Upgrading

- **Attachments of feeder mails are read by the file analyzers again.** In 1.11.0 they were not: the analyzers start in a later task, after the downloaded files were deleted. Feeder mails are now kept with the other uploads (`/app/case/feeder`). A case taken in by 1.11.0 is not repaired: submit the mail again. Expect more file analyzer jobs than with 1.11.0.
- **A file that Cortex loses while receiving it is sent once more.** It was dropped without a second try, about 4 of 70 uploads on a test install.
- **A case says when a file was not analyzed.** A file analyzer that cannot be started counts as a failed one, and the case text says that the content was not analyzed. Redoing a case whose file is no longer on the server is refused, so its verdict stays; that includes most feeder mails taken in before this release.
- **Old uploads are deleted after 30 days, starting the first night after the upgrade.** Uploaded files and mails older than `uploads.retention_days` are removed from the server's work folders (`/app/case` and the mail work folder); nothing removed them before. This cannot be undone: to keep them, set "Keep uploads (days)" to `0`, or `uploads.retention_days` in `settings.json` before deploying. Cases, verdicts, reports and the object store are not touched. A case whose file is gone can no longer be redone: the request is refused and the verdict stays. No migration.
- **Upgrading from 1.11.0: read [docs/operations/upgrading-from-1.11.0.md](docs/operations/upgrading-from-1.11.0.md).** This is a major version because an existing install needs an edit before it can be upgraded (`COMPOSE_PROFILES`), the backend and the feeder must move together, and some settings are no longer read. Eighteen migrations, all additive.
- **An item no weighted analyzer judged is no longer labelled safe.** A URL, IP, domain, hash or file whose analyzers all have weight 0 or all failed keeps its earlier label; case verdicts are unchanged.
- **Object storage can be set on the Settings page.** Superusers set the provider, sign-in, keys and bucket names on Settings > Storage; a save is tested first and applies without a restart. Avatars are now served by the backend instead of signed storage links. Nothing changes unless you save the form. No migration. To roll back after saving, put the same values in `settings.json` first: the previous release does not read the new secret paths.
- **Object storage can be used without stored keys.** `storage.s3.credentials = platform` signs in with the workload's AWS IAM role; `storage.gcs.universe_domain` points the GCS provider at a sovereign cloud such as S3NS. Nothing changes unless you set them. No migration. See [CONFIG.md](CONFIG.md), "Sign-in without stored keys".
- **The email feeder no longer holds the storage key.** Configured by the backend, it uploads through signed links and the backend checks each submission before it is analyzed. Submissions now go to one bucket, `storage.s3.feeder_bucket` (default `suspicious-feeder`), instead of one bucket per mail; buckets already written are still read. **Upgrade the backend and the feeder together:** an older feeder gets no key from the new backend and cannot upload. A feeder with its own `config.json` is unchanged. If you use GCS and had named the feeder's bucket only in the feeder, set the same name in `storage.s3.feeder_bucket`. To roll back, roll both back and let the old version finish scanning first: it does not look in the shared bucket. No migration.
- **An analyst's assistant can look cases up.** `mcp-server/` is a small MCP server the analyst installs, with four read tools (cases, one case, campaigns, one campaign). It runs only with an API key created with the new **Read only** box, which can change nothing. Mail text, attachments and reporters are not sent to the assistant. Migration `profiles` 0022 adds one column. To roll back, delete the read-only keys first (they become ordinary keys without the column), then `migrate profiles 0021` before going back to the old image. See [mcp-server/README.md](mcp-server/README.md).
- **Two very long analyzer lists are cut when saved.** `Crt_sh_*` certificate lists and `Mnemonic_pDNS*` record lists keep their first 250 entries, with the number there were in `result_cut_from` / `data_cut_from`, also in what `?include=report_full` returns. Scoring does not read them, and Cortex keeps its own copy of each job report. No migration; reports already stored are not rewritten and age out with the report cleanup.
- **Judge what the new indicator extractor finds, before switching to it.** `ioc.extractor = record` saves its findings without changing what is analyzed; the case page lists them for CERT and Admin to mark real or not, and `python manage.py ioc_review_stats` counts the marks. Migration `ioc_extract` 0002 adds one table. To roll back, empty it first.
- **Mails with very large headers are no longer analyzed.** A header over 16 KB, long headers over 64 KB together, all headers over 128 KB, or address lists over 32 KB (a few hundred recipients) make the mail a `Failure` case to check by hand, with the original kept as an attachment. The feeder replaces only the attached mail that is over. Roll out the backend and the feeder together. No migration.
- **Sign-in is set on the Settings page.** Superusers set LDAP and OIDC there; current values show, and what is saved is kept over `settings.json` at each deploy. Secrets entered there are stored as `integrations.ldap.bind_password` and `integrations.oidc.client_secret`; the old paths are still read while the new ones are empty. A secret typed on the page is used only for the server it was typed for. Changes apply without a restart. A section seeded from `settings.json` is not re-read by `make up`: after editing the file, run `make seed-config` or `make deploy`. `/api/config/backend/` no longer carries the bind password or client secret, and the profile sync does nothing while no directory server is set. The sign-in backend was renamed, so an open Django admin session has to sign in again. LDAP certificate settings now apply per connection, not to the whole process. No migration.
- **Outgoing mail is set on the Settings page.** Current values show there, and what is saved there is kept over `settings.json` at each deploy. An SMTP password entered on the page is stored as `integrations.smtp.password`, which the shipped Vault policy allows; It is used only for the server it was typed for, and it then wins over `email.smtp.password`, which is still read while the new one is empty: rotate the password on the page, or set `SECRETS_PREFER_SETTINGS=1` to keep `settings.json` in charge. On an install that needs no `settings.json`, `email.links.submissions` is by default `https://<DOMAIN_CORP>/submissions`. No migration.
- **The email feeder is configured on the Settings page and is part of the base stack.** `make up` and `make deploy` create its token (`FEEDER_API_TOKEN`) and, without Vault, `SECRETS_MASTER_KEY`, then import an existing `email-feeder/config.json` once: mailboxes, check interval, IDLE, attachment limits and the mail settings the backend does not have yet. Certificate files are read in the feeder container and imported with their mailbox; one that cannot be read is named, to upload on the page. The feeder's SMTP settings are imported only when the backend names no SMTP server. The SMTP password is imported as `integrations.smtp.password`, if the backend holds none. Docker Compose no longer mounts `config.json`, and the `feeder` profile no longer exists (leaving it in `COMPOSE_PROFILES` does no harm). Only Admins and superusers see the mailboxes and options; CERT users still see the feeder's status and switch it on and off. Migrations `settings` 0021 and `profiles` 0021: `migrate` is all they need. A Helm install or a feeder run from its own `config.json` keeps working from that file until a mailbox is saved on the page.
- **Mail logos moved to the object store.** `email.logos` and `branding.assets` are no longer read. `make up`, `make deploy` and the Helm migrate job run `import_logos`, which moves an existing company logo and reply banner once and names any it could not move (a web address is not downloaded). Upload those on Settings > Branding. Roll out the backend and the feeder together. A feeder run from its own `config.json` (no `FEEDER_API_TOKEN`) no longer reads `mail.logos`: upload those images on the page, and set `s3.media_bucket` there if the backend uses another bucket than `suspicious-media`. An external Helm chart must run `python manage.py import_logos` after `migrate`.
- **Old workflow runs are now deleted as documented.** With `workflows.retention_days` unset, the monthly task could read it as "keep everything" and delete nothing. It now applies the documented 180 days. Set it to `0` to keep every run.
- **`make up` now applies pending migrations** and adds configuration sections the database does not have yet; it changes none that exist. Back up the database before the first `make up` of a new release, as before `make deploy`.
- **A new install needs no file edited:** `make init`, `make up`, `make createsuperuser`. `settings.json` is optional for it; existing files are read as before.
- **Add `COMPOSE_PROFILES` to `deployment/.env` before upgrading.** Cortex, Elasticsearch, ChromaDB, the AI server and the feeder are now optional compose profiles. `make up` and `make deploy` stop until the line exists; `COMPOSE_PROFILES=cortex,search,chromadb,feeder,ai` keeps what `make` started until now. Docker Compose 2.20 or newer is required. With plain `docker compose`, add the line before the next `up`, or the optional services are left out.
- **Check your migrations.** Until this release `make deploy` ran `migrate` and `seed_config` in the container of the previous release, which does not have the new migrations. It now runs them from the new image. After upgrading with an older script, run `make migrate`.
- **Check the TheHive connector's switch before upgrading** (Settings > Connectors). `integrations.thehive.enabled` and `integrations.watcher.enabled` are no longer read. Challenged and hypercare cases, and case comments, now go to TheHive whenever the connector is on and has an address and a key. The switch of an upgraded install may have been turned on by the migration that created it (any saved TheHive address), not by a person. With the switch off, challenges are mailed to the CERT users even if the old flag was on. Watcher syncs whenever its switch is on.
- **MISP follows the connector page.** An address or certificate setting saved there was ignored until now and takes effect with this release. `make deploy` keeps what you change there from now on (next entry).
- **A deploy no longer overwrites connector page settings.** Migration `settings` 0019 adds one column, with a database default. A field changed on the connector page wins over `settings.json` until the file holds the same value, and `seed_config` prints the names of those fields. Values saved on the page before this release were not recorded: save them again after upgrading, or put them in `settings.json`.
- **Analysis workflows.** Migration `workflows` 0001 adds four new tables; `migrate` is all it needs. Roll the Celery worker and beat out with the web tier: the beat task `workflows.tasks.sweep_runs` is unknown to an old worker. Compare mode is off until `workflows.mode.mail` is `compare`.
- **Message-ID lookup and the review queue use indexes.** Migrations `case_handler` 0041 (index on `Case.finalized_at`) and `mail_feeder` 0025 (an empty, indexed `Mail.message_id_hash`) are plain `migrate` steps. Afterwards run `python manage.py backfill_message_id_hash` once (safe to repeat or stop): until it has run, matching a mail by Message-ID keeps the old slow header scan.
- **Case search returns the newest matches** (Elasticsearch keeps the newest 10,000 matches, not the best-scoring 10,000). The index gets a `created` date field the next time a case is indexed; run `python manage.py reindex_cases` once so older cases have it (until then they sort last). No database migration.

### Added

- **Storage page.** Admins and superusers see the object storage in use and its buckets under Settings > Storage, and test each bucket from there. The test writes, reads and deletes a small file in every bucket that exists.
- **Sign-in page.** LDAP directory and OIDC provider, each with a test that saves nothing. The login page offers single sign-on only when it is set up.
- **Outgoing mail page.** Admins and superusers set the SMTP server, login and password, the sender address, the mail texts, subject lines, links and social pages under Settings > Outgoing mail, and send themselves a test mail that names the step that failed.
- **Feeder mailboxes on the Settings page.** Add, edit, test and delete the mailboxes the feeder reads under Settings > Email feeder, and set the check interval, IMAP IDLE and attachment limits. Passwords and client keys go to the secret store and are never shown again. The feeder picks a change up within a minute, without a restart.
- **Mail images on the Settings page.** CERT and Admin users upload the company logo and the reply's Suspicious logo under Settings > Branding. Mails now carry them, and the social icons, as inline attachments, which mail clients show where they block `data:` images.
- **Analysis options on the Settings page.** CERT and Admin users change URL grouping, result reuse, re-checks, AI recovery, the IOC extractor and related options there, with a default, a reset and a history for each. Migration `settings` 0020 adds one table; `migrate` is all it needs. A value already set as a runtime config entry shows as "Set outside this page".
- **YARA rules page.** Write, try on a past case, switch on and off rules for `base.yara` at `/workflows/yara` (`manage_workflows`). Migration `workflows` 0004 adds two tables; `migrate` is all it needs.
- **YARA check for workflows.** `base.yara` scans attachments, files inside archives and mail bodies with a few shipped rules and the rules in the `rules/` folder of `YARA_PATH`, without Cortex. That folder is now mounted read-only in the web and worker containers; the image gains `yara-python`. It is not in the starter workflow; add it in the editor.
- **Known in MISP check for workflows.** `connector.misp` asks the primary MISP instance about a mail's links, domains, IPs and file hashes, and counts only what did not come from Suspicious itself. It is not in the starter workflow; add it in the editor.
- **Inside archives check for workflows.** `base.unpack` opens attached zip, gzip and tar files in memory, within limits, and reports programs, nested archives, links, deny-listed links and what could not be opened. It is not in the starter workflow; add it in the editor.
- **Campaign page.** A campaign recorded by detection has its own page at `/campaigns/<reference>`, with its mails, their verdicts and the TheHive alert link, refreshed every 30 seconds. The Campaigns table and the campaign line on a case link to it. A user with a limited scope sees only the mails in that scope.
- **A platform-only install.** `docker compose up` starts the platform alone; `COMPOSE_PROFILES` adds Cortex, search, ChromaDB, the AI server and the feeder ([CONFIG.md](CONFIG.md#12a-optional-services)). On a new database the Cortex and ChromaDB connectors start disabled when their profile is off, and administrators are told on Home and Submit when no analysis engine is enabled.
- **Workflow runs are deleted after 180 days** (`workflows.retention_days`; `0` keeps them; no migration). A monthly beat task, `workflows.tasks.delete_old_runs`, deletes finished and failed runs older than that, with their steps, 1,000 runs per query; a waiting or running run is never deleted. Roll the Celery worker out with beat: the task is unknown to an old worker. See [CONFIG.md](CONFIG.md).
- **The AI case narration is shown.** With the `ai_narration` connector on, a narration that passes the verdict lock is stored on the case (migration `case_handler` 0040 adds one nullable column, `Case.narration`; `migrate` is all it needs) and shown, labelled "AI-written summary, checked against the verdict, not reviewed by an analyst" with the model and time, on the investigation overview, in the submission drawer (`narration` on both detail endpoints: text, model, time) and in the HTML and Markdown case reports. Plain text only, at most 4,000 characters. The lock now also fails a Suspicious, Dangerous or Inconclusive narration that reassures ("harmless", "benign", "is legitimate", "safe to open", "no further action" and similar; describing what a mail imitates, such as "a legitimate sign-in page", still passes; English words only). A rejected or empty text is generated once more within the task's time budget; one that fails again is not stored. A provider error is not retried by the connector; the delivery ledger retries a failed delivery up to 3 times. The connector also runs on `case_reassessed`, a narration is hidden once the case's verdict changes, and storing one queues a re-render of the archived Markdown report only. The connector's log line no longer carries the text. See [connectors](Suspicious/Suspicious/connectors/README.md#ai_narrations-automatic-path-allowlist).
- **Recent IOC results can be reused** (`analysis.reuse_hours` per type, off by default; no migration). A URL, domain, IP or hash that another case analysed within the window (suggested 24 hours, hashes 168) is not analysed again: the new case gets its own finished entry on the existing report, for an engine that opts in (Cortex; engines reading local settings always run). Failed, unfinished and older reports are never reused, a re-analysis always runs, files and mail contents are always analysed again. The URL planner's own cross-case step, which never fired, is removed along with `url_analysis.reuse_ttl_days` (the key is now ignored). See [CONFIG.md](CONFIG.md).
- **Analysis workflows, compare mode** (off by default). A shipped mail workflow runs beside today's analysis when a mail case is finalised: allow and deny lists, headers, conversation, links, domains, attachments and stored reputation reports, with points and a verdict table. It records its verdict and steps; it changes nothing on the case, starts no analyzer and sends nothing. Analysts see both verdicts in the **Workflow comparison** section of the investigation page. `python manage.py workflow_compare` counts its verdicts on past analyst-labelled cases or on folders of labelled mail files. No mail is Safe while `scoring.trusted_authserv_ids` is empty. See [analysis workflows](docs/components/backend/workflows.md).
- **More checks in the starter mail workflow.** Where the mail comes from (company, spoofed, outside), links that show one address and go to another, QR codes, shortened links, forms, scripts and hidden text, requests for payment or sign-in, urgent wording, and how many earlier cases had the same sender (a count with no points; stored mails without a sender are not counted). Wording addressed to an AI weighs 10 points when the reader does not see it (hidden, or only in the plain part of an HTML mail), 2 when they do. They run in compare mode only. To make the checks, the mail-text reader (`common/visible_text.py` and its copy in the email feeder) and the link finder (`mail_feeder/mail_utils/link_mismatch.py`) changed, and both also run at ingest: so for an HTML mail with an unclosed `<head>` the text that the AI classifier and the email feeder read has changed (the text after it is now read), even with workflows off; deeply nested or unclosed tags no longer take quadratic time, and a shown address is read from the head of a link's text only. See [analysis workflows](docs/components/backend/workflows.md).
- **Ask a question about a case.** `POST /api/investigations/<case_id>/ask/` has a model answer an analyst's question from the case data (new `case_assistant` connector, off by default; no migration). The case's text, mail body included, is sent to the configured Ollama or OpenAI-compatible address. The model is told when the analysis failed or is incomplete, and to report what a mail claims as a claim, not a fact. Default Ollama model: `qwen3.5:4b`. 10 questions per minute per user; one pending question per user; Suspicious does not store or log the question or answer. See [connectors](docs/components/backend/connectors.md#case_assistant).

### Changed

- **Dependencies are up to date.** Django 6.1.4, axios 1.23.0, es-toolkit 1.53.1 and the other packages fix every open advisory that has a release; Python is 3.12.16, the mail renderer's Playwright 1.66.1, and Elasticsearch 8.19.27 for new installs (change `ELASTICSEARCH_VERSION` in an existing `.env`). Four ChromaDB advisories, four in orjson, one in NLTK and one in Pillow have no fixed release; `security.yml` says why each does not apply.
- **Each release lists what its images contain.** The component list (SBOM, SPDX JSON) of every image is attached to the GitHub release; it was only a workflow file that expired after 90 days.
- **Pull requests get a CI report** on their Artifacts tab: job results, new migrations and changelog lines.
- **The AI case narration is asked for a short plain summary.** The prompt now asks for one plain-text paragraph of at most five short sentences (about 600 characters), no markdown, only facts present in the data, no interpretation of a finding whose meaning is not given, "not available" for a missing result, no check that is not in the data, and one closing sentence on what to check next; the findings are numbered. The fencing of the findings as untrusted data is unchanged. In the findings sent to the model, e-mail addresses become `[email]` and band words are dropped from analyzer names (`Suspicious_Mail_Signals` is shown as `Mail_Signals`), so an echoed name no longer fails the verdict lock. Abuse_Finder reports are left out of the prompt, and SPF/DKIM/DMARC values are worded as "no result in the mail headers" or "domain publishes (no) ... record" so they cannot read as a passed check; the prompt also reserves the band words for the verdict. Before the verdict lock, the connector removes `**`, `__` and leading `#` from the answer. See [connectors](Suspicious/Suspicious/connectors/README.md#ai_narrations-automatic-path-allowlist).
- **Analysis workflows are bounded and store less of the mail.** In compare mode the checks read headers up to a cap (8,000 characters a value; 40,000 for an address header written as a plain list, enough for 500 recipients, and 1,000 for any other; 1,000 for MIME part headers, 4,000 for a part's Content-Type or Content-Disposition; a header block over 64,000 bytes keeps only the headers the checks need, the first two From, Sender and Reply-To included, and counts 3 points as padding); a cut header makes the run at most Inconclusive (a 140 KB Subject of encoded words used to take 700 MB, a 100 KB From a few minutes). A run is Safe only when every base check ran and answered, whatever the workflow marks required. Stored steps keep a link's host and the first segment of its path only (not one that holds an address or a long token) and number attachments instead of naming them; notes no longer quote subject or sender-name words, attachment extensions or declared types, nor the server name of an unverified Authentication-Results header. `scoring.trusted_authserv_ids` given as a single string now names no server in the workflow (it was read as a set of characters; today's scoring already ignored a string), and the Django admin refuses anything but a list of names. See [analysis workflows](docs/components/backend/workflows.md).

### Fixed

- **Mail authentication results are read method by method.** SPF, DKIM and DMARC results in `Authentication-Results` are parsed as separate results, and the worst one is kept when a method repeats. `scoring.trusted_authserv_ids` is read only when it is a list.
- The final and "verdict changed" mails no longer fail when no submissions link is set.
- Mail texts and links saved per section are used by case mails, not only by the feeder's reply.
- The feeder sends through an SMTP relay that asks for no login.
- The "submission received" mail is sent from the sender address, not from the SMTP login.
- With no mail server set, a mail is skipped with one log line instead of failing and being retried.
- **Large zip attachments are checked again.** The attachment check read the position of a zip's file list as its size, so a zip with more than about 2 MB of content was reported as listing too many entries and its file names were never checked. Such mails can now get the `archive_with_executable` and related findings, live.
- **Web-submitted files are analysed again.** A direct upload and the attachments of an uploaded mail did not reach the file analyzers (`FileNotFoundError` in the worker), and `attachment_checks`, `mail_consistency` and the workflow's message checks could not read an uploaded mail; `attachment_checks` reports were also dropped for a job id over 50 characters. Web mails can now score higher than before where those checks are on. A direct upload is now kept under `/app/case/files`. No migration.
- **Vault TLS deploy scripts.** A Vault container still serving plain HTTP after the TLS upgrade is now recreated and unsealed wherever `unseal-vault.sh` runs (`make up`, `make deploy`, `make redeploy`, `make unseal`); before, `make deploy` read it as unreachable and the apps moved to https without it. Without a terminal and a keys file it is left as is with a warning naming `make unseal`, unless `vault/config.hcl` has a `seal` stanza; a Vault already serving TLS is not restarted. `make redeploy` generates the Vault certificate before it starts Vault. `VAULT_TLS_FORCE=1` rotation works on every run: the `vault/tls` and `vault/ca` directories stay owned by the host user (taken back if Docker or an earlier version left them to root or uid 100), only `vault.key` goes to uid 100, and a run that fails before the final renames keeps the old pair. The Vault scripts read `VAULT_PATH` from `.env` as Compose does. A Vault not initialised yet no longer makes `make up` prompt for unseal keys and fail.
- **A rollback can still create pattern-watch rules.** The `conditions` column has a database default (migration `settings` 0022), so code of the previous release can add rules on the upgraded database.

## [1.11.0] - 2026-12-11

### Upgrading

- **Upgrading from 1.10.0.** Migrations `profiles` 0017 and 0018 only change the permission options of a model that has no table (the groups `Admin`, `CERT`, `CISO` and the new `BlocklistReader` are created or completed by `migrate`). The backend and the UI must be deployed together: the UI now reads `permissions` from `/api/auth/me/`, so a new UI against a 1.10.0 backend hides the elevated menus until the backend is updated. The `SUBMISSION_ELEVATED_GROUPS` setting no longer exists (it was fixed in `settings.py`). The new `mail_consistency` connector is off by default; check its health after enabling it. Migration `connectors` 0004 adds one small table (`ConsistencyReview`, the marks of the review list); it is created empty and `migrate` is all it needs. See `docs/operations/upgrading-from-1.9.0.md`.

### Added

- **Duplicate accounts for one person are prevented and can be merged.** One person could end up with two accounts, one from single sign-on (username = employee id, address on the directory's domain) and one made by the feeder from the mail's own address on another domain of the same company. `email.domain_aliases` maps an alias domain to the canonical one; every lookup (SSO login, feeder, MinIO submissions, directory search) now goes through one `normalize_email`, so the alias address finds the existing account. `python manage.py merge_duplicate_users` lists the pairs (dry run by default), and `--apply` merges each pair in its own transaction: cases and other relations move, monthly stats are summed, profiles are merged (blanks filled, dropped values reported), non-reserved groups are added, and the extra account is deactivated, not deleted. Reserved role groups, direct permissions, privileged accounts and groups of three or more accounts are reported, never merged. `--check-directory` skips a pair whose directory uid differs from the canonical account's id; `--report` writes every action to CSV or JSON.
- **Mail consistency compares what the text says about attachments with the attachments.** Six new facts, recording only: `attachment_missing`, `attachment_only_images`, `attachment_name_differs`, `attachment_kind_differs` (the real type read from the content), `filename_repeats_password` and `filename_has_recipient`; English, French, Italian and Spanish. Quoted history, a signature and a warning such as "do not open attachments" are not claims. Capped at 12 points as one group; the setting `attachment_check` switches it off. See [mail consistency](docs/operations/mail-consistency.md).
- **The release you run is shown in the navigation drawer.** The image is built with the git tag as `APP_VERSION` (a local build says `dev`), `/api/auth/me/` returns it as `version`, and the drawer shows it under the logout button, so there is no need to read an image tag (and no `latest` to guess from).
- **A review list for the Mail consistency connector** (Settings > Integrations, Admin and CERT). It lists the cases that got facts in the last 28 days (7 or 90 on request), newest first, with the facts, the reasons and a link to each case, and lets a reviewer mark a case a false alarm or confirmed. The counts at the top are what the four-week log-mode review of the connector is meant to produce. Marks are stored in a new table (`connectors.0004`, one row per case, removed with the case); nothing changes a verdict. See [mail consistency](docs/operations/mail-consistency.md).
- **Docker policy proxy on a Cortex host outside the compose stack** (documentation). The page [docker-policy-proxy](docs/operations/docker-policy-proxy.md) gives the steps to run the body-filtering policy proxy in front of a Cortex host's socket proxy: `log` mode first, how to read what it would refuse, then `enforce`, and how to roll back. The steps were run on a throwaway pair of containers; not on a separate Cortex host.
- **Mail consistency connector** (`mail_consistency`, off by default, records only). Checks whether a reported mail's sender fits the conversation it sits in, to catch conversation hijacking: a sender or Reply-To domain that imitates a domain of the quoted history, a header block pasted into a mail with no thread headers, a mail addressed only to its own sender with a link the history never mentions, and an employee's display name on an address outside the company (a live, bounded LDAP lookup; nothing is copied). The quoted history is read in English, French, Italian and Spanish. Facts and points go in the case report (level info) and never vote. No migration. See [mail consistency](docs/operations/mail-consistency.md).
- **Mail consistency compares a company-address sender with the directory.** Three new facts, recording only: `directory_name_mismatch` (an active person's address under another person's name), `former_employee_sender` (an address whose owner is no longer active) and `unknown_internal_sender` (a company domain with an address nobody has). New settings `mail_attributes`, `internal_sender_check` and `internal_sender_exceptions` (shared and service mailboxes); the connector's health check also tests that active people have an address in the mail attributes. Nothing from the directory is shown. See [mail consistency](docs/operations/mail-consistency.md).
- **A blocklist service account that can read the feed and nothing else.** The feed used to need an Admin or CERT token, so a leaked token could change settings. `python manage.py create_service_token blocklist` now makes `svc-blocklist` in a new `BlocklistReader` group holding only the `read_blocklist` permission (migration `profiles` 0017). Admin and CERT keep read access, so existing tokens work; replace them when convenient. See [blocklist feed](docs/operations/blocklist-feed.md).
- **`make demo`.** From a fresh checkout, `cd deployment && make demo` copies the Meridian example config, runs init, builds and starts a plain-HTTP stack, creates an administrator and loads the demo mails (`DEMO_SKIP_UP=1` for a stack that is already up). Not a production installer.

### Changed

- **The images apply pending OS security updates when they are built.** The base images (`python`, `nginx:alpine`) lag the Debian and Alpine archives, so a freshly built image carried fixed vulnerabilities: on the dev stack Trivy found 27 fixable HIGH or CRITICAL in the backend and 32 in the UI, and 22 and 13 after a build that only refreshed the base. The backend, UI and feeder Dockerfiles now run `apt-get upgrade` or `apk upgrade`, and the release workflow builds with `pull: true` and a per-run `REFRESH_OS_PACKAGES` argument so the cached layer is not reused. Result: the UI 0, the backend and feeder 1 each, the same `setuptools 70.3.0` entry the upstream `python` base image shows on its own (no `setuptools` is installed). A build is no longer byte-for-byte repeatable from the same commit: the packages are those of the build day.
- **A blocklist feed token is kept to the feed.** The `svc-blocklist` account already held only `read_blocklist`, but any token can read what every signed-in user can: the aggregate statistics, the home summary, submissions and the profile. A token whose account holds only the feed permission is now refused (403) everywhere except `/api/blocklist/`; an account that also holds a real role is unaffected. Found by the authorization matrix of the 2026-12 test campaign. The API documentation and schema stay readable without a login on purpose: they describe the API and hold no data.
- **The `ai_model` health line warns about plain IMAP on port 993.** With `imap_use_ssl` false and `imap_port` 993 (the implicit-TLS port) a plain client hangs and the review-folder label sync fails with no hint. The health detail now names the mismatch and says to set `imap_use_ssl` to true. Health stays ok: the AI verdict does not depend on IMAP.
- **The mailbox scan creates a case and queues its analyzers, instead of starting them itself.** Starting a Cortex job costs about a second and a case starts about six, so the one serial scan loop turned 150 reported mails into cases at about nine a minute (17 minutes). The feeder path now uses the same `dispatch_case_analysis` task as the web upload, so the worker's processes launch in parallel: on the dev stack the same 150 mails became cases in under two minutes, each with the same seven jobs and the same verdicts. A case shows as `CREATED` until its task runs.
- **Submission and dashboard scoping read the role permissions** (no change in who sees what). Which submissions a user opens, which dashboard scopes they may pick, and who may set a CISO scope to `ALL` now come from `view_all_submissions`, `view_scoped_submissions`, `dashboard_all_scopes` and a new `grant_all_scope` (migration `profiles` 0018) instead of group names. The `SUBMISSION_ELEVATED_GROUPS` setting is gone: it was hard-coded in `settings.py`, so it could not be overridden without rebuilding the image; change a role's permissions in the Django admin instead. A table test pins ten kinds of user. See [roles and permissions](docs/components/backend/roles-and-permissions.md).
- **The UI asks for permissions, not group names.** `/api/auth/me/` and the login response now carry `permissions` (the role permission codes the user's groups hold) next to `groups`; the routes, nav, Settings, the Investigation page, the CISO scope dialog and the AI model tile read them (`can(me, "edit_case")`, `ProtectedRoute requirePerm`). Who gets in is unchanged. The persona and role-badge checks still read groups. Update the backend and the UI together: a new UI on an old backend hides the elevated menus until it is updated. See [roles and permissions](docs/components/backend/roles-and-permissions.md).
- **Six role checks use the new permissions** (no change in who gets in). `IsAdminOrCERT`, `IsCaseEditor`, `IsInvestigator`, the AI model classes and the dashboard check now ask whether the user's role group holds the permission (`HasPerm`), instead of naming groups. A superuser outside the role group is refused exactly as before; staff and superusers still reach the dashboard. A table test pins every role, superusers, staff, anonymous and inactive users. See [roles and permissions](docs/components/backend/roles-and-permissions.md).

### Fixed

- **Updating a TheHive alert no longer erases the tags an analyst added.** Both update paths wrote the complete tag list Suspicious wanted, and TheHive replaces the list it is sent. A mail joining a campaign rewrote the campaign alert's tags, and pushing a case again rewrote the case alert's tags, which also removed the challenge flow's `challenge` and `mail` tags from an alert that came from a challenge. The campaign update now sends tags only to add one that is missing, on top of the alert's own; the push reads the alert's tags first and replaces only the ones Suspicious owns (`suspicious`, anything under `suspicious:`, the verdict word). If the tags cannot be read, the update leaves them alone. The title, description and severity are still refreshed on every update.
- **The schema declares the month and year limits.** `/api/dashboard/summary/`, `/api/stats/monthly-cases/` (list and aggregate), `monthly-reporters/`, `total-cases/` and `user-cases/aggregate/` now publish month as an integer from 1 to 12 and year from 2000 to 2100, the limits the API already enforces with a 400. A generated client or a fuzzer is no longer invited to send values that are refused.
- **The feeder gives up on a mail it cannot parse.** A mail whose header holds a newline (`HeaderWriteError`) was re-read every poll, 70 times in 12 minutes, and never marked seen. After three unreadable attempts in a row it is marked seen and logged once; it stays in the mailbox for an analyst. Storage, IMAP and network errors are never counted, so a mail still waits unseen until its upload succeeds.
- **A bad `month` or `year` on the stats lists and the home summary is a 400, not a 500.** Found by fuzzing the API: `month=0`, `year=1` and similar reached a date lookup and raised an unhandled error. Month is now 1 to 12 and year 2000 to 2100 on `/api/stats/monthly-cases/`, `monthly-reporters/`, `total-cases/` and `/api/home/summary/`.
- **The published API schema types `groups`, `analyzer_reports`, `url_artifacts`, `case_infos` and `ai_assessment` correctly.** They were generated as `string` while the API returns a list or an object, so a generated client would have misparsed `/api/auth/me/` and `/api/submissions/{id}/`. Found by fuzzing the API against its own schema.

## [1.10.0] - 2026-12-08

### Upgrading

- **Upgrading from 1.9.0: read `docs/operations/upgrading-from-1.9.0.md`.** Back up the database (`make backup-db`), then `make deploy`, rolling the Celery workers and beat out with the web tier (the beat tasks `run_rechecks`, `recover_missing_ai` and `check_disk_space` are unknown to an old worker). Thirteen migrations, all additive: `case_handler` 0033 to 0039, `cortex_job` 0018, `mail_feeder` 0023 and 0024, `settings` 0015 to 0017. Active at once: a plain-text part in our mails; the MariaDB binary log expires after 7 days (`DB_BINLOG_EXPIRE_SECONDS`); every service drops its capabilities; a failed report no longer replaces an older success; the redo button runs the mail AI again; `GET /api/submissions/<id>/` no longer returns `report_full` (ask `?include=report_full`). Off until you switch it on, in the order the document gives: `scoring.trusted_authserv_ids`, the `mail_signals`, `url_evidence`, `domain_intel` and `attachment_checks` connectors, `scoring.recheck_mode` (`log` first), `scoring.ai_recovery_mode` (`log` first), `observability.disk.alert_email`.
- **`connectors.tasks.run_provider_analysis` is removed** (it was a one-release forwarder). Upgrade from
  1.8.x through 1.9.0, or let the Celery queue drain first: a mail AI job queued by 1.8.x code that
  reaches a worker after this release is rejected as an unregistered task, its row waits for
  `fail_stale_jobs` (up to 2 h) and the mail finalises without the AI vote.

### Added

- **Role permissions declared** (migration `profiles` 0016, no table, no behaviour change). Nine permissions (`profiles.investigate`, `edit_case`, `manage_settings`, `view_stats`, `dashboard_all_scopes`, `view_all_submissions`, `view_scoped_submissions`, `view_ai_model`, `manage_ai_model`) and the `Admin`, `CERT` and `CISO` groups holding them are created on `migrate`; a test pins each to the group-name check it will replace. Nothing reads them yet. See [roles and permissions](docs/components/backend/roles-and-permissions.md).
- **Demo mails.** `python manage.py load_demo_mails` submits six fictional mails (four phishing patterns and two legitimate ones, reserved domains only) through the normal upload endpoint, so a new install shows verdicts within minutes. Safe to run twice: each mail has a fixed reference and the case is reused. See [try it with sample mails](docs/getting-started/demo-mails.md).
- **Health checks and a disk-space alert.** The UI (nginx `/healthz`), the Docker socket proxy (`/_ping`) and ChromaDB now report a health status in the compose stack. The beat task `check_disk_space` (every 10 minutes) measures the filesystems in `observability.disk.paths` (default: the logs and the case work directory the container sees), logs each one at or above `warn_percent` (80) or `critical_percent` (90) and, with `alert_email` set, mails when it goes up, as a reminder every `reminder_hours` (24) and when it is back to normal. `GET /api/health/` reports the same under `disk` without ever failing the probe. Docs: `docs/operations/disk-monitoring.md`, `CONFIG.md` 2.11.
- `attachment_checks` connector (off by default; no migration): reads the raw message of a reported mail from the object store and flags what its attachments give away, without running or extracting anything: a program with a document's name (double extension, right-to-left override, invisible characters, padded names), a type that is not what the extension says, a program inside a zip, a macro project in a `.docx`, a PDF that can launch a program, plus facts (protected archive, `.iso`/`.html`/`.svg` carriers, PDF JavaScript). One taxonomy per kind, weight 0.1; a mail with nothing to report gets no report. Docs: `docs/operations/attachment-checks.md`.
- **AI recovery** (migration `case_handler` 0039; off by default, `scoring.ai_recovery_mode` = `off`, `log` or `on`): a mail that finalised without its AI vote because the AI job failed is handed to the AI again by the beat task `recover_missing_ai` (every 10 minutes), once the `ai_model` connector is enabled and its server answers, at most 3 AI jobs a case and only within `scoring.ai_recovery_days` (3) of finalisation. When the AI answers, the case is scored again, the verdict is kept in its history (reason `recovery`, shown as "AI analysis completed") and, if it changed, `case_reassessed` is emitted. Cases an analyst reviewed or a person challenged are never touched. The scoring step moved to `case_handler/reassess.py`, shared with the living verdict. Docs: `docs/components/backend/case_handler.md`.
- **Living verdict in the UI.** The dashboard summary carries a `reassessment` block (cases analysed again, cases that would change, cases raised, and the latest raised ones), shown as a panel "Analysed again" once a case of the period was looked at again. The case detail carries `verdict_history`, shown as a "Verdict history" section in the case drawer once the case has had more than its first verdict. Docs: `docs/components/backend/dashboard.md`.
- Connectors act on a reassessed case (`case_reassessed`, living verdict): `misp` updates the event and replaces its `level::` detection tag (an event no longer keeps the old tag next to the new one, which also fixes a redone case), and feeds the monthly event when the case is now Suspicious or Dangerous; `elastic_siem` indexes the document; `xsoar` opens the incident a case now qualifies for. The blocklist feed already reads the live verdict. Docs: `docs/components/backend/connectors.md`.
- **Living verdict, enforce mode** (`scoring.recheck_mode = enforce`; off by default): a re-analysis that raises a finalised case to Suspicious or Dangerous is applied. The case is scored again, the verdict is kept in its history (`CaseVerdict`, reason `recheck`), and a new connector event `case_reassessed` fires. `smtp_notify` listens to it and mails the reporter that a second, automatic analysis changed the verdict (the layout of the analyst review mail, its own wording and the subject `email.templates.reassessed`, default "Suspicious: case #{case_id} was analysed again: {result}"). `CaseEvent` gets an optional `previous_results`. Downgrades, cases an analyst reviewed or a person challenged, and busy cases are never touched. Rechecks now also skip cases an analyst reviewed. Docs: `docs/components/backend/case_handler.md`, `docs/components/backend/connectors.md`.
- **Living verdict, log mode** (migrations `case_handler` 0038, `cortex_job` 0018; off by default): a finalised case below Dangerous is re-analysed after 1, 24 and 72 hours (`scoring.recheck_stages_hours`), on its URLs, domains, IPs and hashes only, through a new Celery beat task `run_rechecks` (every 5 minutes, at most `scoring.recheck_daily_cap` (2000) analyzer jobs a day). The analyzers run again with Cortex's job cache bypassed (`force=1`), and each `CaseRecheck` records the verdict the case would get now. In `scoring.recheck_mode = log` nothing is applied: the case keeps its verdict, no connector fires and nobody is notified. Docs: `docs/components/backend/case_handler.md`.
- `CaseVerdict` (migration `case_handler` 0037): each case keeps the history of its verdicts (`results`, score, confidence, reason, sources). One `initial` row is written when the case is finalised; `Case.results` and its score fields still hold the current verdict, so nothing reads the table yet. First step of the living verdict (`docs/plans/2026-12-06-living-verdict-design.md` on the docs branch).
- AI gate report: a `ranking` block, per class for the candidate and the baseline, with the area under the precision-recall curve, the Brier score and the recall reached at 0.95 precision. Informational: no check reads it. Docs: `docs/components/analyzers.md`.
- `mail_signals`: two more signals, `envelope` (Reply-To, Return-Path and Sender against From, X-Originating-IP) and `platform` (Microsoft 365 AuthAs, MessageDirectionality, SCL, SFV, country). Recorded in the report; the notes say a Reply-To on another domain and a high SCL, and the rest only next to another unusual fact.
- `mail_signals` connector (off by default; no migration): reads the real header block of a reported mail from the object store and records, as an `info` report that never votes, the Message-ID and whether it matches the sender, a reply with no thread, the Received chain (hops, `with` keywords, times, Date skew), who stamped each Authentication-Results and its SPF, DKIM and DMARC, auto-reply and list markers, and invisible or mixed-alphabet text in the subject and sender name. The header analyzer cannot see these: it receives the `str()` of a dict. Docs: `docs/operations/mail-signals.md`.
- **Django admin: pick a user by name.** Wherever an admin form asks for a user (a case's reporter, last editor and reviewer, the profiles, the monthly stats, the API keys and the five allow and deny lists) it is a search box instead of a select of every user, and the lines read "Jordan Kim (jordan.kim@x.test) · CERT" instead of a bare address. The search reaches the address, the first and the last name. The user list shows the name and the groups and filters by group, region and active flag. Case search also finds a case by the reporter's address or last name. The API key form lists users by name. No migration.
- **Phishing exercise tag** (`Case.is_exercise`, `exercise_domain`, `exercise_source`; migration `case_handler` 0033). A case that refers to a domain of the campaign list (sender, URL host, domain or mail address) is tagged when it is scored; an analyst can set or clear it with `PUT /api/investigations/<id>/exercise/` and an analyst's choice is final. `GET /api/investigations/?exercise=true|false` filters, and `GET /api/dashboard/summary/` reports `exercises` (already counted in `reports`). See [phishing exercises](docs/operations/phishing-exercises.md).
- The preview, screenshot and AI model and dataset bucket names are configurable (`storage.s3.previews_bucket`, `screenshots_bucket`, `ai_models_bucket`, `ai_datasets_bucket`, or `MAIL_PREVIEW_BUCKET`, `SCREENSHOT_BUCKET`, `AI_MODELS_BUCKET`, `AI_DATASETS_BUCKET`); the defaults are unchanged. Needed where bucket names are global (GCS, S3NS) and for AI retraining there. The mail preview retention sweep now cleans the configured preview bucket, not always `mail-previews`.
- `app.secure_redirect_exempt` (default empty): regular expressions for paths served over plain HTTP although HTTPS is forced (Django `SECURE_REDIRECT_EXEMPT`), for trusted in-cluster callers such as the email feeder reading `/api/config/`. An invalid pattern stops startup and names the key.
- **Reviewed-by-an-analyst indicator** (`Case.reviewed_by`, `reviewed_at`; migration `case_handler` 0034). Saving a verdict on a case, one by one or in bulk, marks it; a redo of the analysis clears the mark. The investigations list shows a "Reviewed" chip and filters with `?reviewed=true|false`, and the case detail says who and when (`case_infos.reviewed_by`, `reviewed_at`).
- **Challenge triage** (rules only, no model): each challenge is classified `ALERT` or `ANALYST` with a reason code, stored in `ChallengeTriage`. Mode `integrations.thehive.challenge_triage`: `log` (default, alerts exactly as before), `enforce` (an `ANALYST` challenge sends no alert) or `off`. See [challenge triage](docs/operations/challenge-triage.md).
- **Allow-list entries can include their subdomains.** Each entry of the domain allow-list has a "Subdomains" switch (`AllowListDomain.include_subdomains`, off for every existing and new entry; migration `settings` 0015). When on, names below the entry are allow-listed at job launch, in scoring, for the mail trusted-sender rule and in what is shared to MISP; deny-listed, Watcher-monitored and campaign domains still override. `PATCH /api/settings/list/domains_allow/<id>/` with `{"include_subdomains": true}` changes it and the list history records it as "changed".
- **Pattern watch connector** (off by default; migration `settings` 0016). Admin and CERT define watch rules in Settings > Watch rules (keyword or regex, optional fields: subject, body, sender, URL, attachment name). When a case is finalised, each match is stored on the case, shown as a chip in the investigations list and a section of the case, and mailed once to the connector's `recipients`. It never changes the verdict. API: `/api/settings/watch-rules/`; `watch_rules` on investigation rows, `case_infos.watch_hits` on the detail. See [pattern watch](docs/operations/pattern-watch.md).
- **Connector secrets can be saved from the UI without Vault.** Set `SECRETS_MASTER_KEY` and the secrets are stored encrypted in the database (`StoredSecret`, migration `settings` 0017). Vault still wins when configured; nothing changes until a secret is saved. A stored value that differs from `settings.json` is logged once and named on the connector's Test button, and `SECRETS_PREFER_SETTINGS=1` makes `settings.json` win. See CONFIG.md, "Runtime config + secrets".
- **Hypercare connector** (off by default). The cases of the reporters it lists (`reporters`: emails or usernames) are sent to the SOC when finalised, as an automatic challenge: a TheHive alert, or a mail to the CERT users when TheHive is off. The case timeline says it was automatic, no verdict is proposed (nothing reaches the AI label ledger), the reporter's own challenge statistics are not touched, and the verdict is unchanged. See [hypercare](docs/operations/hypercare.md).
- The downloadable case report (HTML and Markdown) includes the connectors' new information: a Watcher section (sentences for a reporter, details for an analyst) and, per flagged indicator, tables and key findings for the address checks (`url_evidence`), the look-alike and domain-age checks (`domain_intel`) and the Watcher detection.
- A **Watcher** tab and an Overview preview in the Submissions and Investigation drawers, when the `watcher` and `watcher_context` connectors are enabled and Watcher knows a domain of the case: each known domain (links, domains in the mail, sender) with where it appears and what Watcher says. Reporters get sentences, analysts the details. `GET /api/submissions/<id>/about-domains/` also answers `indicators`.
- "About this domain" on each URL group of a submission when the `watcher` and `watcher_context` connectors are both enabled and Watcher knows the domain: plain sentences for the reporter, the details (rating, registrar, dates, takedown, UDRP, what a look-alike imitates) for analysts. New endpoint `GET /api/submissions/<id>/about-domains/`.
- `watcher_context` gains a tier-2 analyzer, `Watcher_Detection_1_0`, for look-alikes Watcher has confirmed. It only records until an administrator turns on the connector setting `detection_counts`, then a confirmed look-alike counts as suspicious (never Dangerous alone) and stops a reputation "clean" from making the link Safe.
- `watcher_context` connector (off by default): shows what Watcher knows about the domains in a case (monitored and its rating, legitimate, confirmed or suspected look-alike) as an info-level report that never votes. The `watcher` sync now also keeps Watcher's confirmed and suspected detections. See `docs/operations/watcher-context.md`.
- The `watcher` connector also reads Watcher's corporate keywords and corporate domains at each sync; the `url_evidence` brand check uses them beside the company domains.
- `url_evidence` connector (off by default): reads the address of each URL for specific tricks (a domain before the `@`, a disguised IP, a free or dynamic host, the company name on another host, an address or another URL inside the link) and records points and reasons in a report. It only records for now: it never votes. See `docs/operations/url-evidence.md`.
- **`domain_intel` connector: look-alike domains and domain age** (built in, off by default, no account needed). `Lookalike_Domain_1_0` compares each analysed URL host, domain and mail-address domain with your own domains and reports imitations (same name on another top-level domain, look-alike characters and punycode, one or two characters off, the name inside a longer one); it is local. `Domain_Age_RDAP_1_0` (opt-in with `rdap_enabled`) asks the domain's registry when it was registered and reports under `young_days` (30) as suspicious. Both are analyzer reports weighted in Settings > Analyzer scoring and start at weight 0.1 (a catalogue entry can now ask for a starting weight). See [domain intelligence](docs/operations/domain-intel.md).
- **QR codes drawn in the mail are decoded.** The mail renderer container gains a `/scan` route (`zxing-cpp`, QR, Micro QR and rMQR) that decodes the rendered preview, so codes made of table cells, block characters or inline images are found. Their web addresses become URL artifacts of the mail (analysed like any link) and the case shows a "QR code in the mail" section with the decoded text. Rebuild the `mail-renderer` image with this release. See [QR codes](docs/operations/qr-codes.md).
- **Hidden content shown in the case** (`Mail.content_flags`; migration `mail_feeder` 0024, after the link-mismatch 0023). When a mail is read, hidden or split content is recorded and shown as "Hidden content": text addressed to an AI reader (`ai_directed_text`), 40 or more characters of CSS-hidden text or comments, Unicode tag characters, many zero-width characters, and a plain-text part that differs from the HTML part. It does not change the score. See [hidden content](docs/operations/hidden-content.md).
- **Blocklist feed.** `GET /api/blocklist/<domains|urls|ips|hashes>/` (Admin or CERT token; `days`, `limit`, `fmt=text|json`; ETag and 304) returns the indicators of the last 30 to 90 days of cases still judged Dangerous, one per line, for proxies, DNS and firewalls to poll. An indicator is listed only if it is itself malicious, and never if it is one of your own domains, allow-listed, a campaign (simulation) domain, a public suffix or shared host, or a private address; the domain deny list is included. See [blocklist feed](docs/operations/blocklist-feed.md).
- **Links that go elsewhere** (`Mail.link_mismatches`; migration `mail_feeder` 0023). When a mail is read, each HTML link whose visible text is a web address on one site but whose target is another is recorded (gateway-rewritten links are decoded first, undecodable ones skipped) and shown in the case as "Links that go elsewhere" (`case_infos.link_mismatches`). It does not change the score. See [link mismatch](docs/operations/link-mismatch.md).
- **Triage speed and workload on the dashboard.** `/api/dashboard/summary/` gains `triage` (and `previous.triage`): median and 90th percentile of the time to verdict (created to first finalised), the median time to report (the mail's own `Date` to the case, 0 to 30 days), how many finished cases no analyst saved a verdict on and no reporter challenged, how many were challenged, and campaign reach. A new "Triage" row of five panels shows them with last month's median. Computed live in the selected scope, nothing per person. See [triage KPIs](docs/operations/triage-kpis.md).
- **MISP events link back to the analysis.** Each per-case event ("Email Analysis - Case N") gets a `link` attribute (category External analysis, not an IDS signal) pointing to `<public URL>/investigation?open=N`. The public URL is the one the TheHive alerts already use: `email.links.submissions` without its `/submissions`; without it no link is added. A refused attribute never fails the push.
- `python manage.py score_replay [--road mail|ioc|file|all] [--limit N] [--case ID] [--csv FILE]`
  replays the real finalise scoring path (AI vote, deny and allow lists, embedded escalation) on stored
  cases inside a transaction it always rolls back, and reports two views: Drift (stored verdict against
  replay, analyst-edited cases excluded) and Accuracy (the latest `analyst_verdict` in the label
  ledger against replay: missed threats and false alarms, with 95% Wilson intervals). Run it on a
  restored copy of the database. It replaces `backtest_scoring` for verdict questions; that command
  stays as an approximate tool (analyzer reports only).

### Changed

- `mail_signals` believes only your own servers' Authentication-Results: with `scoring.trusted_authserv_ids` set, each result carries `trusted`, a failure from another server stays in the report but not in the notes, and a mail with no result from your servers says its sender authentication is unknown. Unset, a failure is marked "not verified".
- **Our own mails now have a plain-text part.** The acknowledgement, verdict, modification and challenge mails (and the pattern-watch alert) were HTML only. They are now `multipart/alternative`, plain text first and HTML last (RFC 2046), with the text made from the HTML that is sent: blocks as lines, a table row on one line, a link followed by its address, no preview padding. Screen readers and text clients read them, and spam filters stop scoring them down for having no text. The headers and the HTML are unchanged.
- **The MariaDB binary log now expires** (`DB_BINLOG_EXPIRE_SECONDS`, default 7 days) and a primary with no replica purges it (`DB_BINLOG_PURGE_MIN_REPLICAS`, default 0). Until now the primary logged every row change and never removed the logs, so the data disk filled slowly. Existing deployments take the change at the next restart of `db_suspicious`; see "Database binary logs" in `docs/operations/deploy.md`, including how to free space now with `PURGE BINARY LOGS`.
- `mail_signals` notes: failed SPF, DKIM or DMARC come first, and a Message-ID made by another domain is stated only next to another unusual fact (it was on 17 of 27 mails of a test corpus, legitimate relays included).
- **Lookyloo screenshots are no longer kept as base64 in `report_full`.** Once the PNG is in the object store the field is blanked (about 41% of the stored report bytes on dev). Existing reports: `python manage.py strip_report_screenshots` (`--dry-run` first); it skips any report whose stored image is missing. Scoring and the case report are unchanged; the image is served from the object store as before.
- **`GET /api/submissions/<id>/` no longer returns `report_full` in `analyzer_reports`.** It is the raw analyzer output (a screenshot, VirusTotal or passive DNS report made a response of 2 MB) and the UI never read it. Ask for it with `?include=report_full`. The summary, taxonomy, level, score and target fields are unchanged.
- The Cortex connector's `start` and filtered catalogue lookups run under the `cortex` circuit breaker,
  like `fetch`: while Cortex is down, dispatch stops costing a timeout per analyzer once the breaker is
  open (the call that opens it raises `CircuitBreakerError`). A refusal (`InvalidInputError`) or a missing
  analyzer is an answer and never counts as an outage.
- A dev-only engine (the fixture engine) deactivates its `Fixture_*` analyzer rows when it is disabled or
  unconfirmed, so they stop counting in the Settings weight guard; an engine reactivates an inactive row of
  its own when it uses it.
- **The mail AI abstains on text the ingestion made up.** A mail with no body of its own (the "Encrypted email" placeholder, or a calendar-only mail rendered as its invitation) is no longer classified: the classifier was trained on mail prose, so a vote on it was a guess (a harmless holiday calendar was judged Suspicious, a calendar with a planted link Safe). The AI stays missing for that mail, like an unreadable archive, and the links and the other analyzers decide.
- While the domain-age check reports a young domain, a "clean" vote from a trusted reputation source about it is counted as no data, so a days-old domain no longer turns Safe on a service's silence. Switch: `scoring.young_domain_clean_is_unknown`.
- A domain Watcher monitors is deny-listed (Dangerous) only when Watcher rates it 3 to 6 or does not rate it. A site rated 1 (Unknown) or 2 (Suspicious, not harmful) no longer makes a link Dangerous by itself; it is still never allow-listed.

### Fixed

- **A free-host tenant is its own domain everywhere.** `alice.github.io` and `x.pages.dev` were still treated as `github.io` and `pages.dev` by the look-alike check, the company-domain skip, the Watcher brand domains and the report facts, so a brand look-alike on a free host was missed and an allow-listed `github.io` skipped every tenant. Both extractors now honour the public suffix list's private section, as the others already did. New read-only command `python manage.py check_shared_host_lists` lists allow and deny entries that are a platform (run it before upgrading; see [upgrading from 1.9.0](docs/operations/upgrading-from-1.9.0.md)).
- **Attachment checks do not parse a huge zip directory.** The zip reader kept the first 500 entries but only after `zipfile` had built all of them: a 25 MB zip of empty entries cost about 230 MB and 1.5 s in a worker. The end record is now read first; a central directory over 2 MB (or zip64) is not parsed and gives an `archive_unlisted` info finding.
- **Watch rules cannot hang a worker.** The nested-repeat check missed patterns such as `(a|a)*$`, which ran 9 s on 26 characters and would block a Celery worker on a long mail body. Each search now stops after 0.5 s and counts as no match (a warning is logged); the pattern check stays as early feedback. Adds `regex` as an explicit requirement (it was already installed). The regex error shown on save no longer echoes the raw exception, and the invisible-character class in `visible_text.py` (backend and email feeder) uses explicit escapes: three CodeQL alerts closed.
- **Redo analysis runs the mail AI again.** A first submission hands a mail with a readable archive to the AI classifier, but the redo button (single and bulk) only re-launched the analyzers on the case's observables. A case whose first AI job failed (the inference server was down or timed out) kept "AI missing" and finalised as Inconclusive (`analysis-incomplete`) however often it was redone. The redo now hands the mail to the AI as a submission does; a failed second AI job still keeps the assessment of an earlier successful one.
- **A report that failed no longer replaces an older one that succeeded.** Scoring and the case views took the newest report of an analyzer on an observable even when it was a failure or still running, so a timeout on a second analysis (a redo, or the living verdict's re-analysis) erased what the analyzer had found: a Dangerous finding could drop out of the verdict and the drawer showed the failure. All six places that pick the newest report now share one rule (`cortex_job/cortex_utils/latest.py`): the newest, or the newest successful one when the newest did not succeed; an analyzer that never succeeded keeps its newest report, so a failure is still counted.
- **Helm chart (`kubernetes/suspicious/`): Valkey with generated passwords.** Since 1.7.0 the app refuses a Redis without a password, but the chart ran both Redis instances with authentication off, so a deployment could not start. The two Bitnami Redis subcharts are replaced by a small in-repo `charts/valkey` subchart started with `requirepass`; the two passwords are generated once into `<release>-generated` (kept on upgrade and uninstall) and written to `settings.json` as `redis.broker_password` and `redis.cache_password`. The Redis Services are now named `<release>-broker` and `<release>-cache` (they were `-broker-master` and `-cache-master`), and `appVersion` is `1.9.0` instead of the never-released `1.0.0`, so the images default to a real tag. Upgrading an existing release recreates both Redis pods; their data is only cache and queue.
- **Helm chart (`kubernetes/suspicious/`): security contexts, resources and a fixed gunicorn worker count.** Every container now sets `allowPrivilegeEscalation: false` and the runtime's default seccomp profile; the backend, Celery, beat, feeder and migrate Job also run as uid 1000 with every capability dropped (the UI and ChromaDB images start as root and keep their capabilities); no pod mounts a service-account token; every workload has requests and limits (they were empty, so Autopilot and quota-limited clusters guessed). `suspicious.gunicornWorkers` (default 3) sets `GUNICORN_WORKERS`, because gunicorn's default reads the node's cores, not the container limit (nine workers OOM-killed a 1Gi container on a 4-core node), and `celery.worker.concurrency` sets `--concurrency` when given.
- **Helm chart (`kubernetes/suspicious/`): the mail renderer.** The chart did not deploy the isolated headless Chromium that draws the mail preview, so previews failed on Kubernetes. `mailRenderer.enabled` (default true) adds its Deployment (read-only root, uid 1001, every capability dropped, default seccomp profile, no service-account token), Service and a NetworkPolicy with no egress rule and ingress only from the web app and the Celery worker; the two are given `MAIL_RENDERER_URL`. The image tag follows `appVersion`.
- **Helm chart (`kubernetes/suspicious/`): the AI inference server.** `aiInference.enabled` (default false: the image is not published, build it from `Analyzers/AIMailAnalyzer/inference_server/Dockerfile`) adds the model server behind the `ai_model` connector: one replica with the Recreate strategy, uid 10001, no capabilities, a kept 4Gi volume for the weights (git-ignored upstream, copied in once, see the install notes), a Service on 8090 and a token generated into `<release>-generated` and written to `settings.json` as `integrations.ai_model`. `aiInference.bundleHosts` (host:port of `storage.s3.endpoint`) is required when enabled. The connector itself is still off by default: enable it in Settings > Connectors.
- **Helm chart (`kubernetes/suspicious/`): the web app could not become ready, and the UI could not start.** Found by installing the chart on minikube. The kubelet calls the pod by its IP, which Django refuses with a 400 (unknown `Host`), and with `debug` off it also redirects plain HTTP to HTTPS: the app's startup probe failed until the pod was killed. The three probes now send `Host: localhost` and `X-Forwarded-Proto: https`, and `settings.json` gets `app.allowed_hosts` = your list plus `localhost`, the chart's Service names and the ingress host. The UI image's nginx proxies `/api/` to a host named `suspicious` and exits when it does not resolve: `suspiciousUi.backendAlias` (default true) adds a Service of that name.
- **Helm chart (`kubernetes/suspicious/`): ChromaDB with its token proxy, and its data on the volume.** The app requires a Chroma token (`common/clients.py`), but Chroma has no authentication and the chart ran it bare. Chroma now runs as uid 1000 with an nginx `token-proxy` sidecar (uid 101) that checks `X-Chroma-Token` and a fixed list of routes (the same as `deployment/docker/chroma-proxy/default.conf.template`), the token is generated into `<release>-generated` and written to `settings.json`, and a NetworkPolicy leaves only the proxy port open. `chromadb.service.port` is now 8080, the proxy's port: the Service is headless, so DNS returns the pod address and a `targetPort` is not applied. The data volume was mounted at `/chroma/chroma`, the path of Chroma 0.x; Chroma 1.x persists to `/data`, so the data was lost at every restart. It is mounted there now.
- **Helm chart (`kubernetes/suspicious/`): `feeder.enabled`** (default true). The email feeder cannot start without a mail connector and `storage.s3` ("You must provide a configuration for 'S3 Bucket'"), so an install made to try the rest of the stack crash-looped it. With `false` the feeder's Deployment, Service and config Secret are not rendered.
- **Helm chart (`kubernetes/suspicious/`): MariaDB instead of the Bitnami MySQL chart, and no password to set.** The chart pinned `docker.io/bitnami/mysql:8.0.42`, an image that no longer exists on Docker Hub (nor under `bitnamilegacy`), so a default install could not start its database. The `mysql` dependency is now an in-repo MariaDB 11.4 subchart (`charts/mariadb`, the database of the Compose file) started as the image's mysql user (uid 999) with every capability dropped; the Service is still `<release>-mysql` and the values key is still `mysql`. `mysql.auth.password` and `mysql.auth.rootPassword` are no longer required: left empty they are generated once into `<release>-generated` and kept on upgrade. **Upgrading a release that ran the Bitnami MySQL cannot reuse its volume** (a different server and data layout): dump it, install, restore, or keep `mysql.enabled: false` with an external database. `mysql.architecture` and replication are gone.
- A reported mail with no sender no longer vanishes. Submitting a `.msg` whose sender could not be read raised `1 validation error for EmailDataModel` (`from` was None), the submission was dropped and no case was created. The sender is now optional in the parser, and the `.msg` converter takes the sender, `Date`, `Message-ID` and `Reply-To` from the message's own transport headers when it has them (before, it wrote only From, To, Cc and Subject, and the sender was often a bare display name).
- **Theme contrast on filled colours.** Labels on filled primary, success, warning, error and info colours (chips, buttons, badges) now reach 4.5:1 in every theme (7:1 in High contrast); 17 of 90 combinations did not (for example white on orange in Summer, Autumn and Sunrise). The feeder status badge keeps its green, amber or red under themes that restyle chips, and Valentine is no longer reported as a dark theme.
- The sender of a reported mail is now saved. The parser calls it `from_addr` and the mail record read `mail_from`, so `Mail.mail_from` was empty on every mail. Existing mails stay empty; new ones fill the TheHive challenge's From, the SIEM export, and the planner's "same domain as the sender" ordering.
- **Narration no longer receives raw analyzer reports.** The prompt used to embed up to 20 `report_full` blobs of 4,000 characters verbatim, which carry text the attacker wrote (display names, URLs, file names, page text). Each analyzer now contributes its name, level, category and up to 8 taxonomy tags, every string is stripped of invisible characters and of sentences that address an AI, capped, and the block is fenced and declared to be data. The verdict lock after the model call is unchanged. The automatic path already allowed only `ollama` and `openai_compatible`; the vendor providers stay manual-only.
- **The text the AI classifier reads is what a person sees.** The text taken from an HTML mail (the fallback when there is no plain part) no longer includes CSS-hidden blocks (`display:none`, zero font size, zero opacity, `hidden`), HTML comments, script and style, and zero-width, bidi, variation-selector and Unicode tag characters are removed from every body text. The same parser (`common/visible_text.py`, a copy in the feeder) is used by the feeder, the web-submission parser and the label sync, so training and live text stay alike. The plain part is still preferred when present. Re-embed note: only HTML-only mails and mails with invisible characters read differently; measure the gap with `ai_model_text_gap` after upgrading.
- **Calendar invitations are read.** A mail whose only body was a calendar part read as "Encrypted email" with no text, and the links, organizer and attendees of an invitation (in `LOCATION`, `DESCRIPTION`, `URL` and the conference fields, inline or as an `.ics` attachment) were never extracted, so a calendar-borne phishing link was not analysed. The invitation is now parsed (`common/calendar_text.py`, a copy in the feeder): its links and addresses become observables of the mail, and a calendar-only mail reads as its invitation. See [calendar invitations](docs/operations/calendar-invites.md).
- A site on a free host (`evil.pages.dev`, `alice.github.io`) is now its own domain, not the platform's. Reputation lookups, allow-lists and the same-domain-as-sender check no longer treat every tenant of a shared host as one site.
- **Two mails from one reporter in the same second no longer collide.** The feeder named a submission's working folder `<sender>-submission-<YYMMDDHHMMSS>`, keeping only the one-second date part of the mail's reference, so two mails from the same sender in the same second shared a folder and the second failed with "Destination path ... already exists" (only one of three mails sent together was fetched). The folder now carries the whole reference.
- The `watcher` sync now removes the monitored and legitimate domains Watcher no longer lists. Before, a domain removed in Watcher stayed denied (or allow-listed) here for good. Rows added by hand are kept, and an empty answer or a failed fetch removes nothing.

### Removed

- `email-feeder/.local/` (476 files of a `pip install --user` tree: pytest, pygments and their dependencies) was committed by mistake on 2026-11-09 and is no longer tracked. Nothing in the image build or the tests used it; `.local/` is now ignored.

### Security

- Gunicorn's control socket is switched off (`control_socket_disable` in `gunicorn.conf.py`). Gunicorn 27 opens one by default, in `/app/.gunicorn`, and nothing here uses it; older releases ignore the setting.
- Every service now drops all Linux capabilities and adds back only what it needs: none for Elasticsearch,
  RustFS, `ai_inference`, ChromaDB and Valkey; a short list for MariaDB, the ChromaDB nginx proxy, Vault and
  Traefik (table in `docs/operations/deploy.md`). MariaDB (primary and replica) and `ai_inference` gain
  `no-new-privileges`. Sec-Gemini roadmap item 3.2.
- New `docker_policy_cortex` service between Cortex and the Docker socket proxy: it reads container
  create and image pull request bodies and refuses privileged containers, host binds outside the
  job directory, images not in the analyzer catalogs and endpoints analyzers do not use
  (Sec-Gemini VULN-01 residue). It ships in `DOCKER_POLICY_MODE=log` (forward and log what it would
  refuse); set `enforce` once the log shows no `would_deny`. `docker_proxy_cortex` now answers to the
  alias `docker-proxy-upstream`, and Cortex's `docker-proxy-cortex` name points at the new service, so
  Cortex's configuration is unchanged. New optional `.env` keys: `DOCKER_POLICY_MODE`,
  `DOCKER_POLICY_EXTRA_IMAGES`, `DOCKER_POLICY_PATH`. See `docs/operations/deploy.md`.

## [1.9.0] - 2026-11-26

This section also holds the changes of 1.7.1 to 1.8.2, which never got sections of their own. Upgrading
from 1.8.2 (what production runs): read "Upgrading" below first.

### Upgrading

- **Before upgrading, check that Settings > Connectors shows the Cortex connector ENABLED.** Until
  this release its enabled flag only gated the analyzer sync; it now gates every new Cortex job, so a
  Cortex connector switched off earlier stops all new Cortex analysis after the upgrade. The webhook
  URL (`/api/cortex/webhook/`) and its secret are unchanged.
- Log lines about job fetch, stale job rescue and analysis dispatch moved from the
  `tasp.cron.update_ongoing_case_jobs` and `tasp.cron.fetch_and_process_emails` loggers to the
  `connectors` logger, so operators grepping `update_cases.log` must look in the connectors log.
- **The mail AI verdict is an `ai_model` analysis-engine job; the `mail_ai` provider slot is
  removed.** Jobs queued before the upgrade still finish: the old task
  `connectors.tasks.run_provider_analysis` stays one release as a forwarder that runs the
  `provider-` row through `ai_model` on the engine path. `ai_model` keeps its name, config and
  enabled state. The "last enabled analysis connector" guard (409 `last_analysis_connector`,
  `force: true`) now applies only to general-purpose engines, and `ai_model` does not count as
  one. After `ai_model` is disabled, its already-queued jobs (retries included) still call the
  inference server. An `Analyzer` row named like the AI role that a Cortex sync created or that
  still belongs to Cortex is taken over by `ai_model` on the next mail; the Cortex sync no longer
  creates or claims that name. With Cortex
  enabled, each mail now triggers one extra Cortex catalogue lookup for the AI analyzer name. Log
  lines of the AI job ("mail AI provider failed", shadow store) moved from the `connectors.delivery`
  logger to `connectors.contrib.ai_model`. A third-party connector that sets `provides="mail_ai"` no
  longer loads (listed in the connector load errors); `Connector.analyze` is no longer called:
  implement the `analysis` engine contract (`catalog`, `start`, `run`, `on_started`, `on_result`).
- **Deploy order: roll the Celery workers out before or together with the web tier.** An old
  worker rejects the new `connectors.tasks.run_engine_job` task as unregistered; the mail's AI row
  then waits for `fail_stale_jobs` (up to 2 h) and the mail finalises with the AI missing.

### Added

- `fixture_engine` connector (dev and tests only, inert until `confirm_fixture` is true): an instant fake analysis engine whose verdicts come from markers in the value, plus a "Running without Cortex (dev)" recipe in `docs/components/backend/connectors.md`.
- `cortex` connector (category Analysis, provides `analysis`): Cortex config, health and the 60 s analyzer sync now live in the connector framework, using the existing `integrations.cortex` section. `Analyzer` gains a `source` column; disabling the last enabled analysis connector needs `force: true` (409 `last_analysis_connector` otherwise).
- Settings "AI model" card for Admins, shown while the `ai_model` connector is enabled: connector
  health, circuit breaker state with a reset, active version and age, label counts, the retrain
  schedule and a Retrain button, the latest candidate with its gate checks, the shadow comparison
  with review, promotion and rollback, version history with counters, the label mix with a jump
  warning, flagged labels with resolve, and a review queue of AI and evidence disagreements and
  campaign conflicts. New endpoints under `/api/ai-model/`: `candidates/`, `jobs/`, `ledger/`,
  `flags/`, `queue/` (Admin and CISO), `retrain/`, `flags/<id>/resolve/`, `breaker/reset/`
  (Admin); `status/` gains `health`, `breaker`, `schedule`, `counts`, `jobs` and `ledger`. The
  breaker state is now published through the shared cache (`breaker:<name>`), so the card shows what
  the workers see. The `ai_model` gallery tile points to the card. See `docs/components/analyzers.md`.
- Shadow scoring, promotion and rollback of AI model versions. An admin starts a gate-eligible
  candidate as the shadow (`POST /api/ai-model/shadow/start/`); every new mail is then also scored
  by it in the same classify call, under its own deadline (`AI_SHADOW_TIMEOUT`, default 8 s) and
  its own server slot, so a slow shadow never makes a live pass wait, and
  the answer, the verdict it would have given and a campaign dry run (what detection would have
  done with its classes) are stored without touching any live verdict, campaign or event. Promotion
  needs 7 days, 500 live results, reviewed Safe/Dangerous flips and alert-delta cases, a passing
  gate recheck and no running job; it is refused by the service otherwise. New endpoints under
  `/api/ai-model/` (status, versions, shadow, reviews, recheck, extend, promote, rollback, discard;
  reads for Admin and CISO, writes for Admin). The inference server follows the registry and is
  brought back within five minutes after a restart; a shadow bundle the server refuses never
  blocks a promotion or rollback. Daily per-version counters, label purity and a
  60-day age warning. `python manage.py ai_model_engine_replay <version_id>` measures how the
  scoring engine reacts to the shadow's calibrated confidence before a first promotion. Compose and
  `.env.example` gain `AI_SHADOW_TIMEOUT`. See `docs/components/analyzers.md`.
- `python manage.py ai_model_retrain [--wait [--timeout S]] [--status] [--cancel]` exports the
  label ledger, starts a training job on the `ai_inference` server (`POST /v2/train`) and polls it
  every 30 s for up to 6 hours. A finished job is registered as a `candidate` model version with
  its gate report (`eligible: false` when a gate check failed); the active model is never changed.
  A failed or cancelled job registers nothing and its uploaded files are deleted. New connector
  fields `retrain_enabled` (default false) and `retrain_interval_days` (default 30): a daily check
  starts a retrain when enabled and the newest version is older than the interval; a failed or
  refused scheduled retrain pauses it for 7 days. `--status` shows a failed job's reason as the
  inference server gave it (filtered). Compose:
  `ai_inference` joins the storage network and gets `AI_BUNDLE_HOSTS`, `AI_TRAIN_THREADS` and a
  memory limit (`AI_INFERENCE_MEM_LIMIT`, 8g); see `deployment/.env.example`.
- A model registry: `ai_model.models.ModelVersion` (statuses `candidate`, `shadow`, `active`,
  `previous`, `discarded`, `failed`; one `active`, one `previous`) and `ModelEvent`, read-only in
  the admin. Version 0 is a row without a bundle that runs the legacy weights. Retrained versions
  are stored as verified bundles in the `ai-models` bucket; their manifest SHA-256 is pinned in the
  registry.
- The inference server's `POST /v2/reload` loads a bundle (`active: null` goes back to the legacy
  weights) and refuses one with a hash mismatch, an unknown preprocessing version or another
  encoder. Classify with a retrained version returns calibrated probabilities and a `tier` (High,
  Medium, Low) from the bundle's cutoffs; version 0 keeps its answer and has no tier. Calibrated
  confidences are lower: on the 505-mail dataset the median `confidence_ai` goes from 100 to 87 and
  Inconclusive from 0.1% to 4.6% (`tools/confidence_shift.py`). The "before" figures come from
  retraining version 0's recipe and scoring held-out folds, not from the shipped version 0 weights,
  which have seen these mails, so live version 0 confidences differ. See "Retraining" in
  `docs/components/analyzers.md`.
- `POST /v2/embed` takes an optional `preprocessing` (`legacy-first128` by default,
  `chunkmean-tokens-v1`, `chunkmean-words90-v1`); the `campaign` profile always uses the first 128
  tokens. The label sync now embeds folder rows in `chunkmean-tokens-v1`, the form retraining uses
  (up to 8 encoder passes per mail instead of 1). `python manage.py ai_model_reembed_ledger
  [--limit N] [--dry-run]` re-reads the mails of older rows over IMAP and re-embeds them; the
  training export leaves out rows still in another form and counts them (`left out N`).
- A label ledger for the `ai_model` connector (`ai_model.models.LabelRecord`, append-only). A sync
  about every 24 hours (schedule 86400 s, counted from when Celery beat started) reads the analysts'
  review folders over IMAP, read-only (`BODY.PEEK[]`), matches each forwarded mail to a case by
  Message-ID and stores its folder label, its embeddings from the new `POST /v2/embed` route and a
  small snapshot, never the mail text. New connector fields: `imap_host` (empty: no sync),
  `imap_port`, `imap_user`, `imap_password` (secret), `imap_use_ssl` and `imap_folders` (the eight
  training folders by default, matched on the last segment of the mailbox path, so `INBOX.1_SPAM`
  works). IMAPS checks the certificate against the worker container's system CA store. Analyst
  verdicts and reporter challenge proposals add rows while the connector is enabled. A Dangerous
  folder label against a Safe verdict, or the reverse, flags the folder row and keeps it out of
  training until resolved. See "Label ledger" in `docs/components/analyzers.md`.
- `python manage.py ai_model_backfill_labels [--folders] [--dry-run]` records verdict rows for
  existing cases that have none yet (the case's current class under its last editor, dated at its
  last update) and proposal rows for challenged cases, sets the case of folder rows that matched
  none, and, with `--folders`, syncs the review folders without the per-run cap and time budget.
  `--folders` is also how to run a sync at once; no API route starts one.
- For analysts, the campaign line of the AI model assessment section shows the folder labels of the
  other cases in the campaign ("Labelled by analysts: 3 Dangerous, 1 Safe") and a "Campaign members
  disagree" warning. The API's `ai_assessment.campaign` gains `labels` and `members_disagree` for
  elevated viewers only.
- An "AI model assessment" section in the submission drawer and the investigation overview, shown
  while the `ai_model` connector is enabled and the case has an assessment: class, confidence tier,
  runner-up on tier Low, model version, campaign line and, for analysts only, cross-check facts
  (`cross_check` is `null` for a reporter). Otherwise the older AI classifier caption stays. The submission and investigation detail APIs gain `ai_assessment`.
- The AI mail analyzer runs as a connector, `ai_model`, and no longer as a Cortex job. It is off by
  default. With the connector enabled, a mail is handed to it, and the result is stored as an
  `AiAssessment` per case (model version `v0` today) plus the case's AI result, score, confidence and
  category. The model server gets a `/v2` API (`AI_INFERENCE_TOKEN`): every `/v2` route except
  `/v2/health/live` and `/v2/health/ready` needs the token, and answers 503 when the server has none
  set. Set the same token in `integrations.ai_model.token`. See `docs/components/analyzers.md`. The
  AI analyzer card reads Cortex reports, so it stays empty for new cases. The AI result in the
  overview still shows.
- Campaign detection runs from the `ai_model` connector. Its `case_finalised` hook queues a Celery
  task, `connectors.tasks.run_campaign_detection`, that adds the mail to the ChromaDB collection
  `suspicious_mails` and, when the AI result is `DANGEROUS` and at least three similar mails are
  found, creates or joins a campaign and sends `campaign_updated`, so TheHive raises its campaign
  alert. The task does not run under the connector's circuit breaker, so a ChromaDB outage does not
  stop classification. A failed run is retried up to three times (after 30, 60 and 120 s), then
  logged at ERROR with the case id and the error class. An object store that answers
  `access_denied` or `invalid` is not retried and is logged at once. A case deleted before the task
  runs is skipped, and headers that cannot be parsed are dropped and the mail is detected without
  them. Set `integrations.chromadb.collection_name` to `suspicious_mails` in `settings.json` (there
  is no Settings field for it), or the `chromadb` cleanup connector, which deletes documents older
  than 15 days by default (`threshold_days`), never removes old campaign documents. The name is read
  from the `chromadb` connector's configuration, so a configuration saved for it in the database
  wins over `settings.json`. The `ai_model` health check and a one-time worker warning report the
  mismatch.
- `python manage.py ai_model_campaign_replay <campaign_ref>` replays a campaign the Cortex AI path
  built through the connector's detection, from the members' Cortex AI reports, and compares the
  members. It checks membership only, covers the stored members plus the campaign-less `DANGEROUS`
  Cortex-reported mails between the lowest and highest member id, and changes nothing: the
  transaction is rolled back, the mails are compared in an in-process Chroma and no event is sent.
  It cannot replay a campaign the connector built. It holds the campaign's member row locks for the
  whole replay, so a replay on the newest campaign can make live detection retry briefly: run it
  off-peak or expect retries. See `docs/components/analyzers.md`.

### Changed

- Analysis engine layer (`connectors/engines.py`): every analysis job is started, fetched and
  announced through enabled `analysis` connectors (contract `catalog`, `start`, `fetch`, `webhook`;
  Cortex is the first). Disabling the `cortex` connector now stops new Cortex jobs; jobs already
  started are still fetched. Several engines may be enabled at once and a case waits for all of
  them. New generic webhook route `POST /api/connectors/<name>/webhook/`; `/api/cortex/webhook/`
  forwards to it. A failed analyzer start writes a `ConnectorDelivery` row (event `start`).
  `fail_stale_jobs` applies each engine's own `stale_job_timeout_seconds` (7200 when absent). See
  `docs/components/backend/connectors.md`.
- Scheduled connector syncs now write at most one success row per hour to the delivery ledger (failures are always written), which changes what the Watcher deliveries list shows.
- Case report (HTML and Markdown) redesigned: one block per indicator with type-specific details
  (location, Whois/RDAP, categorization, URL, hash, VirusTotal), key findings and a connector
  summary ordered by severity with a legend; mail and file cases now show their indicators and
  analyzers, mail cases the AI model assessment; raw analyzer output is no longer embedded. The AI
  model section is built for the user who downloads the report: a reporter sees no cross-check and
  no campaign labels. In the Markdown, URLs and addresses in the text are defanged so viewers do
  not link them; indicator values and the VirusTotal link sit in code spans.
- Documentation: `docs/getting-started/examples/deployment-env.example` is a faithful copy of
  `deployment/.env.example` (current image versions, `AI_*`, `CELERY_*`, `BACKEND_URL`,
  `FEEDER_API_TOKEN`). `CONFIG.md` documents the Redis cache socket timeouts (3 s, fail fast), the
  feeder `imap-idle` key and the backend-provided feeder S3/SMTP config, and the previously
  undocumented env vars (`CELERY_*`, `CORTEX_NO_PROXY`, `FEEDER_CA_BUNDLE`, `MAIL_RENDERER_PATH`,
  `SVC_PREFIX`, `DB_SERVER_ID`, `LOG_LEVEL`). Install, migration and deploy guides now say that
  `ai_model` is off by default and that `AI_INFERENCE_TOKEN` is created by hand and must equal
  `integrations.ai_model.token`.

### Fixed

- A repeated finalisation of a case already in a campaign sends `campaign_updated` again, and
  TheHive's campaign sync is idempotent, so the alert is not duplicated. The run also stores the
  case's ChromaDB document if it is missing and tags the campaign's members, so a worker killed
  after the campaign rows were written no longer leaves the campaign unannounced. Two runs for one
  case at the same time make one campaign. While ChromaDB is down, a case already in a campaign
  is still announced on each try, and the task retries so that its document and the members'
  tags are written once ChromaDB is back.
- A refusal from the AI inference server no longer stores or logs the server's detail text: the
  `ai_model` delivery error and the worker log carry only the HTTP status, because a 422 detail
  echoes the request, so the mail body. A `503` the operator must fix keeps a fixed phrase
  (`models unavailable`, `vectorizer unavailable` or `token not configured`).
- A mail uploaded through the web form now appears in the TheHive campaign alert's material (its
  headers, bodies, `.eml` and attachments). Its object-store location is not recorded, so the
  material is read from the submission's tar archive, under the same member and size limits as
  the `ai_model` mail reader, and at most 10 MB plus one byte is read from each file (a larger
  attachment is listed as too large, as from the object store). A web-uploaded mail whose archive
  can no longer be read is still missing from the alert.
- The trusted-sender check (`scoring.trusted_authserv_ids`) now finds a feeder mail stored under
  its submission prefix. It never overrules the AI for a mail uploaded through the web form: the
  uploader wrote that file, `Authentication-Results` headers included.
- A connector `url` field (type `url` in the connector's schema) is now checked when its
  configuration is saved, through `PUT /api/connectors/<name>/config/` or the Django admin's
  runtime config page: it must use `http` or `https`, name a host and carry no user name or
  password. Any other value, for example `file:///etc/passwd` or `http://user:pw@host`, is refused
  with HTTP 400 and an error on that field; the value is not echoed. An empty optional url is still
  accepted. Values saved before the check, or set in `settings.json`, are not rewritten: the
  connector's "Test connection" button (`POST /api/connectors/<name>/test/`) reports them as an
  invalid saved url without running the health check, and the `ai_model` connector fails its calls
  with `url is not a valid http(s) URL`.
- Deleting a user no longer deletes the allow-list, deny-list and campaign-list entries they added.
  The `user` link on those six list tables is now nullable and set to empty on deletion, so the
  entries stay and only lose their author (migration `settings/0014`). Before, the entries vanished
  with the account and left no row in the Settings change history.
- A `fetch_emails` worker killed mid-run (SIGKILL, OOM) no longer stops email polling for up to
  30 minutes. The run lock now has a 120 s TTL that the running task renews every 30 s, so a dead
  worker's lock expires within two minutes while a long poll keeps it. A run also no longer
  releases a lock another run has since taken.
- A report scored before its target was allow-listed no longer keeps a malicious score. `finalise()`
  now re-applies the allow-list to the case's stored reports: a match is rewritten to safe and the
  original result is kept in the new `AnalyzerReport.pre_allowlist` field (migration
  `cortex_job/0016`); if the entry is later removed the original is restored. The case Overview of
  both drawers gets an Allow-list section and each report an Allow-listed chip, with the original
  result in the expanded row. Cases already finalised need "Redo analysis" to pick this up.
- Submitting while the Celery broker is down now returns 503 `broker_unavailable` with a
  `Retry-After` header instead of a 500, so automations can back off. `/api/health/` also reports
  `checks.broker`; it is informational and never fails the Docker healthcheck.
- The analyzer weight guard now also protects each kind of evidence. Zeroing the last weighted
  analyzer of one kind (all URL analyzers, say) used to be accepted as long as another kind kept a
  positive total, and that evidence then always scored Safe. The weight update is now refused when it
  would take a kind's weight from above 0 to 0, with a message naming the kind. A kind is known from
  the report types an analyzer has produced; one that never ran is held only to the existing total check.
- A mail uploaded through the web UI no longer ends as Failure with "No analyzers ran". The submit
  view queued a second, empty launch task for the case the mail pipeline had already opened; it
  stamped the case as launched and finalised it before the real launch started. That second task is
  no longer queued, and the launch task now reopens a finalised case whenever it has jobs to launch.
- A mail uploaded through the web UI no longer launches its Cortex jobs inside the request. A mail
  with many links could pass the 120 s gunicorn timeout, so the worker was killed mid-launch: the user
  saw "Internal Server Error" and the later jobs, the AI analyzer included, never started. The upload
  now returns once the case exists and a Celery task launches the jobs. This needs the new shared
  volumes `mail_case_data` and `mail_work_data` (`/app/case` and the mail work dir, mounted in
  `suspicious` and `suspicious_celery`); `make deploy` creates them. The image must be the new one
  when the volumes are first created, so they inherit the runtime user as owner.
  A case now waits 15 minutes (was 2) for that launch before it finalises on whatever jobs exist, and
  one finalised before the launch task ran is reopened when the task does run, so its jobs are scored.
- Allow-listing a domain now covers its `www.` URLs when scoring. Only the bare host matched, so a
  link to `www.<listed domain>` kept its analyzer scores (VirusTotal, MISP), counted as a finding on
  an unlisted target and could turn a clean internal mail Dangerous. Other subdomains are still not
  covered.
- A mail uploaded through the web UI no longer creates two cases. The mail pipeline already opens
  the case and launches its analyzers; the submit view then opened a second, empty case for the
  same mail, which is the one the UI showed. It finalised as Safe in seconds with no analyzer
  results and no AI score. The submit now adopts the pipeline's case.

### Removed

- The Cortex AI path. The Cortex `AI_Mail_Analyzer` (its catalog entry, `AIMailAnalyzer.json`, the
  thin client `ai_mail_classifier.py` and its `aimailanalyzer:local` image), the server's legacy
  `/classify` route, the `inference_url` analyzer item and the `172.17.0.1` host port of
  `ai_inference` are gone. The server is reachable as `http://ai_inference:8090` on `suspicious_net`
  only. The backend no longer launches a Cortex AI job (`launch_cortex_ai_jobs`, `manage_ai_jobs`)
  and `case_handler/campaigns.py` (campaign detection on reconcile) is gone.
- **Breaking: an instance that does not enable `ai_model` has no AI vote.** A mail case gets
  `results_ai = Inconclusive` and scoring treats the AI vote as missing, as when the Cortex AI job
  failed. Such a mail is then `Dangerous` when the number of malicious analyzer results is at least
  one third of the scored ones, rounded down, and at least one, or when a domain or URL is
  deny-listed, and `Failure` when no result scored. Otherwise it finalises as `Inconclusive` (rule
  `analysis-incomplete`), unless an allow-list majority makes it `Safe` or an embedded indicator
  raises its band. So after the upgrade most mails that the analyzer count does not make `Dangerous`
  finalise as `Inconclusive` instead of `Safe` or `Suspicious`, and the submitter's notification
  mail, the TheHive challenge text and the dashboards show that. Without the connector there is no
  campaign detection either. **Upgrade step: enable `ai_model` (and set its `url` and `token`) as
  part of the upgrade.**
- Historical Cortex AI reports on existing cases are still parsed and still kept out of the weighted
  blend. Keep `integrations.cortex.analyzers.ai` in `settings.json`: it names the `Analyzer` row the
  connector's ledger row and the AI vote's weight use (without the key the name is
  `AI_Mail_Analyzer`). The Cortex analyzer sync no longer reports that role as missing from Cortex
  and leaves its row active.
  `integrations.cortex.analyzers.ai` must name the AI vote's analyzer only, never a Cortex analyzer
  you run for other jobs: the `ai_model` connector adopts the analyzer row of that name (and the
  Cortex catalogue sync skips it), so Cortex would stop dispatching that analyzer.
- The inference server's `public` model variant. No route classified with it: the server no longer
  loads or hot-reloads `models_public/`, `/health` lists only the `personal` variant, and
  `ai_inference` no longer mounts `models_public/`.

## [1.7.0] - 2026-10-27

A connector framework rewrite (pluggable contrib connectors, lifecycle events, a
delivery ledger), a rebuilt scoring engine, a Cortex job/webhook re-architecture
around a `CaseAnalyzerJob` ledger, a redesigned settings UI, and secret
management moving to HashiCorp Vault.

### Upgrading from 1.6.x

Run `make db-auth-migrate` once (step 1), then `make deploy` (alias `make upgrade`). Deploy applies
the single new migration (`settings` 0013) and handles most of what follows; check these first.

1. **Data services now require authentication. Do this first.** `make deploy` refuses to run
   until Redis, Elasticsearch and ChromaDB enforce passwords, and a 1.6.x stack stops at
   "Data service chromadb_proxy is not running". Back up (`make backup-db`), then run
   `make db-auth-migrate` once. It takes the app down for about 2 minutes, drops sessions, the
   Redis cache and queued tasks (cases in flight are re-synced by the 5-minute sweep), backs up
   `.env`/`.env.data` as `*.pre-db-auth.<epoch>` and generates the service secrets. Details and
   rollback: `docs/operations/deploy.md`.
2. **Vault now serves TLS.** `make up` and `make deploy` generate a Vault-only CA and server
   certificate (`deployment/vault/tls` and `deployment/vault/ca`), switch `VAULT_ADDR` in `.env`
   to `https://` (the old file is kept as `.env.bak-vault-tls`) and restart Vault, which then has
   to be unsealed, so have the unseal keys ready (the script asks at a terminal and otherwise
   leaves Vault sealed with a message). Stored secrets are kept. Anything else that talks to
   Vault must use https and trust `vault/ca/ca.pem` (`VAULT_CACERT`).
3. **New `mail_renderer` container.** Mail previews are drawn by an isolated Chromium, and
   `wkhtmltoimage` is gone from the Django image. Compose pulls
   `ghcr.io/thalesgroup-cert/suspicious-mail-renderer`. Existing previews keep working; shrink
   them with `manage.py regenerate_mail_previews --all` (about 20 KB each instead of 14 MB).
4. **The AI analyzer needs its inference server.** `AI_Mail_Analyzer` is a thin client of the
   `ai_inference` service (compose profile `ai`; the `make` targets include it, plain
   `docker compose` needs `--profile ai`). It is built locally from `Analyzers/AIMailAnalyzer`
   and bind-mounts the model weights (`models/` and `models_public/`, not in git). `make deploy`
   and `make build` now rebuild the `aimailanalyzer:local` and `mailheaderanalyzer:local`
   images Cortex runs; before, nothing did, so an upgraded host kept the old self-contained AI
   analyzer and never called the inference server. If AI verdicts go missing after the upgrade,
   run `curl http://172.17.0.1:8090/health` first. See `docs/components/analyzers.md`.
5. **Traefik and Docker access.** If your `traefik.yaml` defines `providers.docker`, remove it
   (`make deploy` checks). Cortex reaches the Docker daemon through a socket proxy, and the stack
   network is split into `data`, `storage` and `cortex`; `make network-check` verifies it.
6. **Elasticsearch 8.19.23.** Set `ELASTICSEARCH_VERSION=8.19.23` in `.env`, run `make deploy`
   and re-run `scripts/es-security-bootstrap.sh`. Data is kept.
7. **Object storage.** No config change is needed (`storage.provider` defaults to `s3`). With an
   HTTP proxy configured, an external `storage.s3.endpoint` must be listed in `NO_PROXY`. Web uploads now
   go to one bucket, `storage.s3.web_bucket` (default `mail-submissions`); existing buckets are
   left alone.

Behaviour changes you may notice:

- An allow-listed link no longer turns a mail flagged by another analyzer, or by the AI, into
  Safe. Mails that the allow-list used to clear by majority can now keep their flagged verdict.
  Letting an allow-list overrule the AI for authenticated company mail is opt-in through
  `scoring.trusted_authserv_ids` (see `docs/operations/allow-lists.md`).
- VirusTotal verdicts come from the engine detection count, so a clean site with many
  resolutions or contacted domains is no longer scored suspicious or malicious.
- Mail the feeder cannot upload (for example during a storage outage) stays unread and is
  retried, instead of being lost.
- A CISO sees only their own submissions and challenges for users in their scope; editing a
  case is limited to CERT and Admin.
- `integrations.cortex.stale_job_timeout_seconds` now defaults to 7200 (2 h, was 86400). A Cortex
  restart leaves its running jobs InProgress for good, and this timeout is what frees the case;
  raise it only if an analyzer legitimately runs longer than that.

### Added
- **Allow-list and the AI**: with `scoring.trusted_authserv_ids` set (off by default), an allow-list can
  overrule the AI on a mail from a company domain that a trusted gateway reports `dmarc=pass`, when every
  link and address in it is allow-listed or on a company domain. See `docs/operations/allow-lists.md`.
- **Investigations**: CERT and Admin can select cases on the Investigation list and, from a bar
  at the bottom of the screen, override their verdict or redo their analysis in one go
  (`POST /api/investigations/bulk/verdict/` and `/bulk/redo-analysis/`, up to 100 cases).
  Each case is handled on its own and the result lists what was updated, skipped or failed.
  Reporters are emailed about a bulk verdict only when the analyst ticks the box.

#### Connectors
- **Contrib connector architecture** — TheHive, MISP, Watcher, and SMTP
  notification migrated off bespoke integration code onto a common `Connector`
  base with a registry, `ConnectorState`/`ConnectorDelivery` models, and
  Celery fan-out dispatch. `case_created`/`case_finalised` lifecycle events
  replace direct calls into each integration.
- **`ChromaDBConnector`** registered as a builtin — nightly cleanup of expired
  similarity-collection items, wrapped in a background-thread timeout so a
  hung ChromaDB server can't block a Celery worker until the global task
  timeout fires; retires the old ad-hoc cleanup task and beat entry.
- Connector management API and UI: list/toggle/configure/test/deliveries
  endpoints, a category + computed status field, and third-party packaging
  hooks with authoring docs for external connectors.
- Case comments sync to TheHive threads, with challenge reason and proposed
  verdict surfaced in the alert.

#### Scoring
- **Rewritten scoring engine** — a pure `score_case` function over typed
  `Signal`/`CaseVerdict` inputs, with `apply_verdict` as the sole writer of a
  case's scoring fields and a read-only `backtest_scoring` drift command for
  validating engine changes against historical cases.
- **Per-analyzer parser registry** (`AnalyzerParserRegistry`, resolved by name
  or Cortex analyzer id) — dedicated parsers for CirclHashlookup, MISP,
  Urlscan, VirusTotal, Zscaler, the default taxonomy shape, and the AI mail
  classifier (ported onto the same `AnalyzerParser` base, confidence 0-100).

#### Cortex job orchestration
- **`CaseAnalyzerJob` ledger** — an indexed junction table mapping
  `case_id ↔ cortex_job_id`, backfilled from existing `AnalyzerReport` rows.
  The webhook now does a single indexed lookup instead of a broader query, and
  each report is scored immediately on a Cortex success rather than waiting
  for the next sweep.
- Per-job `process_cortex_job` Celery task with a per-case Redis lock; Cortex
  dispatch deferred until after case creation so a slow/failed dispatch can't
  block case creation itself; the cron path slimmed to a fallback role plus a
  stale-job rescue task anchored to `CaseAnalyzerJob.created_at`.

#### Frontend
- Connectors panel rebuilt as a two-pane master/detail layout with a
  recent-deliveries history view; Avatar panel rebuilt as a two-column "Split
  Studio" layout.
- New shared components: collapsible `EnumField` thumbnail grid, `ColorField`
  swatch + hex picker, `MailPreview`, `ResultChip`, `StatusChip`, `SoftCard`.
- Settings scoping (`RuntimeConfig`, `get_scope_config`, scope-aware
  `seed_config`) and a `create_service_token` command for scoped
  config-authority access, feeding the feeder's own config authority.

#### Secrets (Vault)
- **Editable connector secrets from the Settings UI** — Admins/CERT can set and
  rotate `integrations.*` secrets (cortex, thehive, misp, watcher), written
  straight to Vault. New `set_secret` Vault KV v2 write primitive with a short
  TTL cache; the connector config endpoint persists secret fields to Vault and
  strips them from the DB row; UI secret fields echo a mask and leave the stored
  value unchanged when resubmitted blank.
- **Vault → settings.json read fallback for section secrets** — `get_section`
  now resolves each secret leaf from Vault first and falls back to the
  `settings.json` value when Vault is unset or has no value for the key (was
  previously empty when Vault was configured but missing the key). Boot-critical
  secrets read via `get_secret(fail_fast=True)` are unaffected.
- **Auto-seed connector secrets from settings.json into Vault on boot** — when
  Vault is configured and reachable, the app copies any
  `integrations.<connector>.<field>` secret present in `settings.json` but
  missing/empty in Vault into Vault at startup (seed-if-missing; never clobbers
  UI edits, scoped to the AppRole-writable integration paths). Lets operators
  set connector secrets in `settings.json` and have them land in Vault
  automatically.
- **Automatic Vault unseal** — `scripts/unseal-vault.sh` (idempotent) unseals the
  Vault container from a host-only `deployment/vault/unseal.keys` file; wired into
  `make up` (Vault is staged and unsealed before other services) and `make deploy`,
  plus a standalone `make unseal`.
- `make provision-vault` now writes a `suspicious-read` policy that grants scoped
  `create`/`update` on `suspicious/data/integrations/*`, so UI secret editing
  works without a manual policy edit.

#### Automation / SOAR API
- **`external_ref` on every submit endpoint** — the caller's own reference (for
  example a SOAR incident id). Re-submitting the same reference returns the
  original case (HTTP 200, `reused: true`) before any file is stored or
  analyzer queued, so a replayed playbook step cannot create duplicate cases.
  Scoped to the reporter; stored on `Case.external_ref` (migration
  `case_handler.0032`); echoed in the submission list/detail rows and the
  ticket payload; filterable with `?external_ref=` on `/api/submissions/`.
- **`GET /api/submissions/<id>/verdict/`** — a compact poll target for
  automations. `done` is true once the verdict is final; `result` stays null
  until then. Open to the reporting account, so an automation no longer needs
  the investigator role just to wait for a result.
- **`GET /api/lookup/?type=&value=`** — the verdict already on file for a URL,
  IP, domain or hash, without creating a case (investigators only). Powers
  reputation-style enrichment.
- **Cortex XSOAR pack** (`integrations/xsoar/Packs/Suspicious`) — submit
  commands with built-in polling, `suspicious-get-verdict/ticket/report`,
  `suspicious-challenge`, and the `url`/`ip`/`domain`/`file` reputation
  commands returning DBot scores.
- **`xsoar` connector** — opens one Cortex XSOAR incident per finalised case at
  or above `min_verdict` (verdict, rationale, per-observable verdicts, link to
  the case), so cases that start in Suspicious reach the SOC. Skips cases an
  XSOAR playbook submitted; records the incident per case in the new generic
  `ConnectorLink` table so a replayed event opens nothing.

#### AI mail analyzer
- **Persistent inference server.** `AI_Mail_Analyzer` is now a thin, torch-free
  Cortex client that POSTs the mail body to a long-running FastAPI service
  (`Analyzers/AIMailAnalyzer/inference_server/`, compose service `ai_inference`,
  profile `ai`) which keeps the vectorizer and the `personal`/`public` weights in
  memory instead of cold-loading them for every job. Weights are bind-mounted and
  hot-reloaded (periodic mtime check, `POST /reload`) so the monthly retrain no
  longer needs a restart; a half-written or corrupt `.pth` never replaces a
  working model. `/health` is `503` with per-file errors until the vectorizer and
  `personal` models are usable.
- Client hardening: retries on `502/503/504` and connection errors, server error
  detail surfaced in the Cortex error, proxy variables ignored for the private
  bridge-gateway call, `variant`/`inference_url` analyzer config items.
- New `analyzers-test` CI job; tests cover the client, the server (real
  `ResNetMLP` checkpoints, real FastAPI app) and the archive helpers.

#### CI/CD
- CI consolidated onto a single matrix workflow (ruff, Django suite, feeder
  pytest, UI lint/typecheck/vitest-browser/build, docker build matrix) and a
  release workflow that builds, pushes, generates an SBOM, and attests build
  provenance. A full-stack `e2e-deploy` smoke gate boots the real stack
  (Cortex stubbed) and drives one email through feeder → S3 → backend → case →
  ledger → finalise → preview, asserting every hop.
- New `security.yml`: Trivy filesystem scan, gitleaks, and `pip-audit`/
  `pnpm audit` across all four Python/JS dependency sets, gating any PR into
  `main`.
- MkDocs documentation site deploy workflow.

#### Storage
- **Google Cloud Storage provider (partial, not usable end to end yet)**: the
  backend `ObjectStore` can target `gcs` (`storage.gcs`: ADC, service account
  JSON or emulator credentials, V4 signed URLs with key or keyless signing),
  but the email feeder still writes to RustFS through `storage.s3` and the
  backend still reads `feeder_bucket` and the avatar/media/feeder bucket names
  from `storage.s3`. Keep a `storage.s3` section until the feeder and bucket
  configuration move over. See `CONFIG.md`.

### Changed

- **A CISO can challenge a case from the Investigations page.** The drawer has a
  Challenge verdict button for a CISO when the case can be challenged and has not
  been yet. It opens the same dialog as the Submissions page, which is now one
  shared component. The Edit verdict button is no longer shown to a CISO, because
  the API refuses case edits from that role; CERT and Admin keep it.
- **Object storage moves from `minio-py` to `boto3`** behind a provider-agnostic
  `ObjectStore` interface (`common/storage/`). No config change is needed:
  `storage.provider` (or `STORAGE_PROVIDER`) is optional and defaults to `s3`.
  The legacy bucket-per-email tag scanner now needs a provider with free-form
  bucket tags. S3 client timeouts are now 5 s connect and 15 s read with 2
  retries (`minio-py` used 300 s), and botocore honours `HTTP_PROXY`,
  `HTTPS_PROXY` and `NO_PROXY` (`minio-py` did not), so an external
  `storage.s3.endpoint` must be listed in `NO_PROXY`.
- **Allow-lists are a weighted vote in `score_case`**: a strict majority of
  Safe plus allow-listed analyzer weight now yields Safe (rule
  `allow-list-majority`), with dissenting analyzers named in the rationale.
- Old `docker-image-latest`/`docker-image-tags`/`docker-image-test` workflows
  retired in favor of the CI/release matrix above.
- `docker-compose.override.yml`'s dev-only `greenmail`/`openldap` stubs moved
  to an opt-in `docker-compose.dev-extras.yml` — a plain `make up` no longer
  starts them; pass `-f docker-compose.dev-extras.yml` explicitly.
- Per-app log files with corrected logger nesting and a root-logger safety
  net; web-submission case creation no longer logs into the fetch-mail log.
- Out-of-scope submission ids now return 404 instead of 403, including another
  user's id on the challenge endpoint.
- A CISO acting on their own submission gets the reporter view (no analyst
  ticket, no internal comments).
- Mail previews are rendered from sanitised HTML: remote styles, links and
  images and some stylesheets are dropped, and very large mails are truncated.

### Fixed
- **Allow-list bypass**: an allow-listed link in a mail could turn a phishing verdict into Safe 0/100:
  the allow-list majority overruled any dissent, including an analyzer flagging another link or the
  AI on the mail text. It now only overrules dissent about an allow-listed target; any other flag
  keeps the verdict and the rationale names the analyzer.
- **VirusTotal scoring**: when the full report has no engine stats, the verdict comes from the
  analyzer's own detection count ("0/92") instead of the highest taxonomy level. "N resolution(s)",
  "N downloaded file(s)" and "N contacted domain(s)" are tagged suspicious or malicious by Cortex
  and made a clean, well-known site (0/92) score 7 to 10. VirusTotal's community reputation no
  longer turns a clean 0-detection result into suspicious.
- **TheHive challenge push**: runs as a Celery task with retries (1 to 16 minutes) instead of
  inside the challenge request. A TheHive outage no longer stalls the request for ~30 s, and
  the alert is no longer lost, nor reported as sent.
- **Email feeder**: mail is fetched with `BODY.PEEK[]`, so it stays unseen until its upload
  succeeds. The plain `RFC822` fetch set `\Seen`, and a storage outage lost the mail.
- **TheHive challenge alerts**: a rejected rendered-mail attachment is now logged as a
  warning, and when the full alert cannot be built a basic alert (mail subject as
  observable) is still created so the analyst hears about the challenge.
- **Challenge flow**: the emailed challenge link opens a form instead of
  changing the case when fetched, so mail scanners and link previews can no
  longer challenge a case or spend the token. The form and the in-app dialog
  both require a proposed verdict and a reason (10 characters or more). The
  token, the case mark, the proposal and a timeline comment are written in one
  transaction; a second challenge of the same case is refused, and a failing
  TheHive alert no longer turns a recorded challenge into an error page.
- **TheHive challenge alerts** now carry what campaign alerts carry: extracted
  observables, the original mail and its attachments as file observables, an
  indicators section, the case link, the verdict rationale and severity from the
  verdict (artifacts were always empty before). Files are sent either as
  observables (analysed by TheHive) or as alert attachments (evidence, the
  rendered mail), never both, also for campaign alerts. Hash observables are
  tagged with their file name and existing ones get missing tags on the next
  sync. Alert descriptions defang URLs, domains, IPs and addresses.
- **Allow-lists no longer over-reach**: allow-listed IPs no longer launch
  Cortex jobs (email and web submit); an allow-list entry no longer silences a
  deny-listed, Watcher-monitored or campaign domain; MISP no longer receives
  campaign-domain indicators or allow-listed URLs, IPs and hashes (domains and
  URL hosts match exactly).

- **Cortex analyzer launch dispatches asynchronously** from the submit path,
  so a slow Cortex doesn't hold up the request that creates the case.
- **Cortex 5xx responses now retry correctly**, and `category_ai` is bounded
  to its column width instead of erroring on overflow.
- **SMTP send now authenticates** — Microsoft 365 was rejecting outbound mail
  as anonymous relay.
- **Attachment filenames truncated by bytes instead of characters**, which
  was silently breaking object-storage fetch for multi-byte filenames.
- AI mail analyzer confidence was being scaled twice (once in the parser, once
  in scoring), and MISP/Urlscan/VirusTotal parsers now guard against
  non-list/non-dict scalar payloads instead of raising.
- `thehive_alert_id` now persists after a challenge alert is created; TheHive
  attachment upload fixed (wrong endpoint, fragile `.eml` fetch); thread
  comments post as `always_append` instead of a lossy dedup-merge.
- **Install wizard generated an unused secret key** — `install.py` auto-generated
  a Django secret key into `.env` (which nothing reads) while leaving
  `settings.json` `app.secret_key` at the committed sample value, so non-Vault
  installs ran on a publicly known key. The generated key is now written to
  `app.secret_key`.
- Vault provisioning and seeding scripts run the `vault` CLI **inside the Vault
  container** instead of requiring a host binary (previously failed with
  `vault: command not found`).
- Unseal applied only the first key (stuck at `1/3`) because `docker compose exec`
  swallowed the loop's stdin; exec stdin is now tied to `/dev/null`. The key
  parser also tolerates the verbose `vault operator init` layout and reports
  `vault status` on failure.

### Security

- **Vault served over TLS.** The Vault API listener now uses TLS (`vault/config.hcl`), with a
  certificate (SANs `vault`, `localhost`, `127.0.0.1`) signed by a Vault-only CA generated by
  `scripts/gen-vault-tls.sh`. Only the CA is shared with the app containers (`VAULT_CACERT`),
  so trusting it trusts nothing else in the stack. Tested by moving an existing http Vault with
  data to the TLS configuration: data intact, plain http and TLS 1.1 refused.
- **Mail previews rendered by an isolated Chromium.** `wkhtmltoimage` (a 2020
  WebKit, unmaintained) no longer runs inside the Django image. The sanitised
  HTML goes to a new `mail_renderer` container: headless Chromium with
  JavaScript off, every request aborted, no DNS, on an `internal` network with
  no route out, non-root, all capabilities dropped, read-only root, memory and
  process limits, Playwright's seccomp profile so the browser sandbox stays on.
  `wkhtmltopdf` and `imgkit` are gone from the Django image. As a side effect
  previews are clipped to their content and compressed: about 20 KB instead of a
  fixed 14 MB canvas per mail (114 stored previews took 1.6 GB). Shrink existing
  ones with `manage.py regenerate_mail_previews --all`.
- **One bucket for web uploads.** A mail uploaded through the web form used
  to create a bucket of its own, so the bucket count (and the legacy scanner's
  list-and-tag pass over every bucket) grew with each submission. Uploads now go
  to a single `storage.s3.web_bucket` (default `mail-submissions`), one key
  prefix per submission, with no `Status` tag so the legacy scanner skips it.
  Existing per-submission buckets are left as they are.

- **Elasticsearch 8.19.7 to 8.19.23.** The pinned image was behind fixes for
  denial of service through uncontrolled recursion, stack exhaustion, ES|QL CPU
  and memory use and an indexing flaw, and an HTTP request-smuggling issue
  (ESA-2026-68, -74, -77, -78, -141, -185, -196). It is a patch upgrade inside
  8.19, so data is kept. On an existing deployment set `ELASTICSEARCH_VERSION=8.19.23`
  in `.env`, then `make deploy` (or recreate `elasticsearch`) and re-run
  `scripts/es-security-bootstrap.sh`.
- **No upstream error text in API responses.** A failed TheHive push now returns
  a generic "TheHive push failed." (the error, with the TheHive URL, stays in the
  audit log), and the challenge endpoint returns its own fixed "Case already
  challenged" message instead of the exception text. This closes two CodeQL
  `py/stack-trace-exposure` alerts.
- **Frontend dependency fixes.** `vite` 8.1.5 to 8.1.6, `zod` 4.4.3 to 4.6.6
  and the `vitest` family 4.1.11 to 4.1.12 (which brings `@vitest/mocker` to
  the patched 4.1.12), plus pnpm overrides for the transitive `undici`
  (7.30.1), `follow-redirects` (1.16.1) and the copy of `zod` that
  `eslint-plugin-react-hooks` pulls in. `pnpm audit` reports nothing after the
  change; the overrides matter because bumping the direct `zod` alone leaves
  the audit gate red.

- **Backend dependency fixes.** `djangorestframework` moves from 3.18.1 to
  3.18.3 (three published advisories, fixed in 3.18.2), and the OpenTelemetry
  packages from 1.45.0 / 0.66b0 to 1.45.1 / 0.66b1 in the backend and the email
  feeder (one advisory in `opentelemetry-api`, fixed in 1.45.1). `pip-audit`
  reports nothing for the feeder requirements after the bump.

- **Pillow 13.0.0.** `pillow` moves from 12.3.0 to 13.0.0, which carries the
  fixes for the published Pillow advisories (JPEG decoder overflow, TIFF, PDF
  and image-bomb issues; see the 13.0.0 release notes). The backend uses Pillow
  only to validate and resize uploaded avatars, and through CairoSVG; none of
  the 13.0.0 removals or behaviour changes touch those calls. Pillow 13 needs
  Python 3.11 or newer, and the image runs 3.12.
- **No Docker access for Traefik, no Docker socket in Cortex.** Cortex reaches the
  daemon through a socket proxy on a private network that allows only what its
  job runner calls; it narrows the Docker API surface but cannot filter request
  bodies (see `docs/operations/deploy.md`). Traefik routes only from the file
  provider, so its Docker provider and proxy were removed. If your `traefik.yaml`
  defines `providers.docker`, remove it (`make deploy` checks). The Django, Celery, beat and
  feeder containers drop all Linux capabilities and set `no-new-privileges`; the
  UI and Cortex keep only the four they need to switch user.
- **Network segmentation.** The flat stack network is split: MariaDB, Redis and
  the Chroma proxy sit on an internal `data` network, RustFS on `storage`, and
  Cortex with Elasticsearch on `cortex`, each reachable only by the services
  that need it (the UI, reverse proxy, Vault and feeder cannot reach a
  database). `make network-check` verifies the layout and `make deploy` runs
  it and moves MariaDB and RustFS onto their networks on upgrade (one short
  restart). See `docs/operations/deploy.md`.
- **Data services require authentication.** Redis (broker and cache) needs a
  password, Elasticsearch has security enabled with separate service accounts
  for the application and Cortex, and ChromaDB sits behind a token-checking
  proxy on an isolated network. `make init` generates the secrets;
  `make db-auth-migrate` upgrades an existing deployment (a short maintenance
  window, see the deployment docs). The Helm chart does not yet configure
  service authentication.

- Added `SECURITY.md`: Thales PSIRT responsible-disclosure contact (email + PGP
  key) and a threat model scoped to the stack, with explicit in-scope and
  out-of-scope lists.
- First CodeQL run against this body of work triaged: hardened attachment/
  submission path handling (`os.path.basename` at both taint roots), stopped
  logging a Vault write failure's exception string (could echo back the
  secret value on certain HTTP client errors), and `chmod 0600` on the
  installer-generated `.env`. One accepted, documented exception: a
  pre-auth ChromaDB RCE with no upstream fix yet, verified unreachable since
  this app only uses ChromaDB as an `HttpClient`.
- Dependency bumps closing known CVEs: `pillow`, `django`, `jinja2`, `nltk`,
  the `opentelemetry` stack (needed to unblock a `protobuf` fix), and on the
  UI side `vite`, `undici`, `form-data`.
- Mail preview rendering is hardened: HTML is sanitised with an allow-list
  (`nh3`) and rendered without network access.
- CISO scope now applies to submission endpoints (list, detail, verdict, ticket,
  comments, report, mail preview, screenshot, URL analysis); a CISO without a
  profile sees no cases instead of all of them.
- Redis (broker and cache), Elasticsearch and ChromaDB now require authentication
  on the internal network: per-service secrets are generated by `make init`, and
  existing deployments upgrade once with `make db-auth-migrate` (`make deploy`
  refuses to run until then). ChromaDB sits behind a token-checking proxy.
  Known limitation: the Helm chart is not yet configured for service
  authentication and still deploys the unauthenticated data services.
- Submission bucket names are normalised to valid S3 names (uppercase,
  underscores, dots, non-ASCII and long usernames no longer break uploads).

### Documentation

- `deployment/VAULT.md` and `deployment/README.md`: copy-paste Vault bring-up
  runbook, in-container CLI usage, and the auto-unseal workflow.
- Third-party connector authoring docs for the new contrib architecture.

## [1.4.0] - 2026-06-05

Adds the web frontend and the documentation site, plus backend changes for Celery
task processing, observability, and request resilience.

### Added

#### Frontend (new)
- **`suspicious-ui`** — React 19 + TypeScript SPA (Vite, MUI v9, React Router v7,
  TanStack Query v5, Zustand). Pages: Submit, Investigations, Campaigns, Alerts,
  Settings, Dashboard, Profile. Served via Nginx as the `suspicious-ui` service.
- Runtime env injection for the SPA — one image, per-deploy configuration.
- Pixel-exact loading skeletons (boneyard-js).
- Theming overhaul: colorblind / monochrome modes, persisted pinned navbar,
  investigation filters by result.
- Feeder `/health` badge surfaced in Settings and Home.
- Vitest + Testing Library unit tests and Playwright e2e scaffolding.

#### Documentation (new)
- MkDocs Material documentation site (`docs/`, `mkdocs.yml`) — architecture,
  components, operations, installation, contributing.
- Interactive REST API reference generated from the OpenAPI schema.
- Scoped Python code reference via mkdocstrings.
- GitHub Pages deploy workflow (`docs.yml`); docs built on PR.

#### Backend — orchestration & reliability
- **`CaseAnalyzerJob` junction ledger** — Cortex webhook resolves cases via a
  single indexed lookup; per-job `process_cortex_job` Celery task; atomic
  `case_id ↔ cortex_job_id` write in `run_analyzer`; immediate scoring on Cortex
  success; backfill + stale-rescue (`fail_stale_jobs`) tasks.
- **Celery replaces cron** — `suspicious_celery` worker + beat; `redis_broker` and
  `redis_cache` (Valkey 9); `suspicious_cron` removed; task wrappers for all 9 jobs;
  failed-task admin with requeue action.
- Mail-preview pipeline rebuilt — `eml2png` CLI replaced with imgkit, render
  offloaded to Celery with a self-healing sweeper, lazy on-miss re-render,
  regeneration management command.
- Opt-in MariaDB read replica with primary/replica router (R6).

#### Observability & health
- OpenTelemetry tracing: init module, named spans on cron/scoring entry points,
  `trace_id` injected into all JSON logs via `TraceIdFilter`.
- Grafana Tempo stack for distributed tracing.
- JSON logging + OTel SDK in the email feeder.
- `/api/health/` endpoint + container healthcheck; deepened feeder `/health`
  (IMAP + MinIO subsystem checks); standalone AIMailAnalyzer health probe.

#### Security & resilience
- SSRF IP-literal denylist on URL submission (S3).
- New security layers and metrics.
- HTTP resilience layer (`common/http_client`): `TimeoutHTTPAdapter`,
  `make_session`, retry + circuit breakers — wired into Cortex sync/fetch and
  TheHive calls.
- `settings.json` validated at boot via a pydantic schema (M8).

### Changed
- Dashboard summary/aggregate views cached in Redis (2 min TTL).
- Storage migrated from MinIO to S3-compatible (`rustfs`).
- `docker-compose.yml` image tags are now version-driven (`SUSPICIOUS_VERSION`).
- Mail handling: new email time limits and final-email template updates.
- Dependency refresh (backend + feeder).

### Performance
- Killed N+1 queries and high-cardinality FK `list_filter`s in admin.
- Deep FK prefetch across the mail chain in TheHive challenge, scoring,
  and MISP update paths (P1/P3/P4).
- `sync_user_profiles` filtered to active users with chunked iteration (P5).
- ChromaDB `n_results` parameterised (default 20).
- Index cleanup: dropped duplicate `Meta.indexes`, `fuzzy_hash` to indexed field.

### Fixed
- 52 fixes across scoring, templates, Cortex sync exception handling, watcher
  sync, dashboards, and the frontend/backend integration.

[1.4.0]: https://github.com/thalesgroup-cert/suspicious/releases/tag/v1.4.0
