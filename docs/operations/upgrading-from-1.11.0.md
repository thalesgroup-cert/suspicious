# Upgrading from 1.11.0

What to do before and after moving from `v1.11.0` to `v2.0.0`. The full list of changes is the `[2.0.0]` section of `CHANGELOG.md`. Coming from an older release, read [Upgrading from 1.9.0](upgrading-from-1.9.0.md) first.

It is a major version because an existing install cannot be upgraded without the steps below.

## Before

1. **Back up the database:** `make backup-db`.
2. **Add `COMPOSE_PROFILES` to `deployment/.env`.** Cortex, search, ChromaDB and the AI server are now optional. To keep everything that `make` started until now: `COMPOSE_PROFILES=cortex,search,chromadb,ai`. `make up` and `make deploy` stop until the line exists. Docker Compose 2.20 or newer is required.
3. **Check the TheHive and Watcher switches** in Settings > Connectors. `integrations.thehive.enabled` and `integrations.watcher.enabled` are no longer read: the connector's switch decides.
4. **Check the MISP address and certificate setting** on the connector page. Values saved there were ignored until now and take effect with this release.
5. **Plan the backend, the UI, the workers, beat and the feeder together.** An older feeder gets no storage key from the new backend and cannot upload.
6. **Decide how long uploads are kept.** From the first night, uploaded files and mails older than 30 days are deleted from the server for good. To keep them longer, add `"uploads": {"retention_days": 90}` to `settings.json` before deploying; `0` keeps everything. Afterwards it is "Keep uploads (days)" on Settings > Analysis options.

## Deploy

```bash
cd deployment
make deploy     # migrates from the new image, then restarts in order
make status     # every service should be healthy
```

`make deploy` runs the script of the release you have checked out, so update the repository first. If you upgraded with an older script, run `make migrate` afterwards.

With your own Helm chart: run `python manage.py import_logos` after `migrate`, and do not mount a feeder `config.json` once its mailboxes are saved on the Settings page.

### Migrations

All additive: new tables, columns and indexes. Nothing is rewritten.

| App | Migrations | What |
|---|---|---|
| `case_handler` | 0040, 0041 | the AI narration; an index on the finalisation date |
| `cortex_job` | 0019 | an index on analyzer and status |
| `ioc_extract` | 0001, 0002 | findings of the new indicator extractor, and their review marks |
| `mail_feeder` | 0025 | an indexed hash of the Message-ID |
| `profiles` | 0020 to 0022 | two permissions; read-only API keys |
| `settings` | 0018 to 0022 | pattern-watch conditions, values changed on a page, change history, feeder mailboxes |
| `workflows` | 0001 to 0004 | analysis workflows and YARA rules |

In a rehearsal from `v1.11.0` on a nearly empty MariaDB 11.4, the first seventeen took about 12 seconds in all. On a large database the new indexes on cases, mails and analyzer jobs take longer: try them on a copy first.

## After

1. `python manage.py backfill_message_id_hash`, once. Until then, finding a mail by Message-ID stays slow.
2. `python manage.py reindex_cases`, once, if you use search. Until then older cases sort last.
3. Settings > Email feeder: check that the mailboxes were imported, and test each one.
4. Settings > Branding: check the mail logos, and upload those that `import_logos` could not move.
5. Settings > Connectors: save again anything you had changed only on that page before this release.

## What changes as soon as it is deployed

| Change | What you may notice |
|---|---|
| Mails with very large headers are not analyzed | a `Failure` case to check by hand, with the original attached |
| An item that no weighted analyzer judged is not labelled safe | it keeps its earlier label; case verdicts are unchanged |
| Authentication results are read method by method | the DMARC, SPF or DKIM result of a few mails can differ |
| Uploads older than 30 days are deleted each night | redoing a case whose file is gone is refused; its verdict stays |
| Attachments of feeder mails reach the file analyzers again; 1.11.0 did not analyze them | more analyzer jobs; a mail taken in by 1.11.0 must be submitted again |
| Redoing a case whose file is no longer on the server is refused | most feeder mails taken in before the upgrade; their verdict stays |
| Web-submitted files reach the file analyzers | more analyzer jobs for web submissions |
| `settings.json` no longer overwrites what was changed on a connector page | `seed_config` prints the fields it kept |
| The feeder's `config.json` is imported once, then ignored under Docker Compose | change mailboxes on the Settings page |

Analysis workflows, the new indicator extractor, IOC result reuse, the AI narration and the case question box stay off until you switch them on.

## Rolling back

Put the previous image tags and the previous repository version back, then deploy. Leave the schema as it is: `v1.11.0` code was checked against the upgraded database and can still write to its tables.

Before rolling back:

- **Delete read-only API keys.** The older code does not know the restriction, so they would become ordinary keys.
- **If you saved storage, sign-in or mail settings on the new pages,** put the same values in `settings.json`: the older release does not read the new secret paths.
- **Let the backend finish the feeder's pending submissions,** then roll the feeder back with it.
