# Upgrading from 1.9.0

What changes between `v1.9.0` and the next release (about 250 commits), what to do before and after `make deploy`, and in which order to switch on what is off by default. The full list is the `[Unreleased]` section of `CHANGELOG.md`.

> **Released as 1.10.0 (2026-12-08):** everything below except what arrived later and ships with the next release: the `mail_consistency` connector (step 3b), the permission-based role checks with migrations `profiles` 0017 and 0018, the `svc-blocklist` token, the UI reading `permissions`, and `make demo`. If you already run 1.10.0, apply only those. From 1.9.0, `profiles` 0016 is in 1.10.0 and 0017 and 0018 come after.

## Before

1. **Back up the database**: `make backup-db`. The migrations below only add (see the table), but a backup is the one way back.
2. **Check Settings > Connectors**: the Cortex connector and, if you use the mail AI, `ai_model` must show enabled (unchanged from 1.9.0).
3. **Drain old tasks if you can.** `connectors.tasks.run_provider_analysis`, the one-release forwarder, is gone: a mail AI job queued by 1.8.x code that reaches a worker afterwards is rejected, waits for `fail_stale_jobs` (up to 2 hours) and the mail finalises without the AI. Coming from 1.9.0 this does not apply.

## Deploy

```bash
cd deployment
# first add COMPOSE_PROFILES to .env: CONFIG.md 1.2a
make deploy        # pull, migrate, restart in order (docs/operations/deploy.md)
make status        # every service should say healthy, including the UI, the Docker proxy and ChromaDB now
```

Roll the Celery **workers and beat out together with the web tier**: three beat tasks are new (`run_rechecks`, `recover_missing_ai`, `check_disk_space`) and an old worker rejects a task it does not know.

### Migrations

All additive (new tables and columns, choices, nothing rewritten):

| App | Migrations | What |
|---|---|---|
| `case_handler` | 0033 to 0039 | exercise tag, reviewed-by, challenge triage, `CaseVerdict` (verdict history), `CaseRecheck` (living verdict), the `recovery` reason, a foreign key kept when its editor is deleted |
| `cortex_job` | 0018 | `CaseAnalyzerJob.recheck` |
| `connectors` | 0004 | `ConsistencyReview`: the marks of the mail consistency review list (empty at creation) |
| `mail_feeder` | 0023, 0024 | links that go elsewhere, hidden content flags |
| `profiles` | 0016 to 0018 | declares the role permissions (no table); `migrate` then creates the `Admin`, `CERT` and `CISO` groups if missing and grants them their permissions. The permissions are not read until the checks are switched; 0017 adds `read_blocklist` and the `BlocklistReader` group, 0018 `grant_all_scope`. Move blocklist pollers to `create_service_token blocklist` when convenient: their Admin or CERT tokens keep working |
| `settings` | 0015 to 0018 | include-subdomains on allow-lists, pattern watch (and its grouped conditions), stored secrets |

## What changes as soon as it is deployed

| Change | What you may notice |
|---|---|
| Our own mails (acknowledgement, verdict, review, challenge, pattern-watch alert) are `multipart/alternative` with a plain-text part | nothing, except in text-only mail clients and spam scores |
| The MariaDB binary log expires after 7 days (`DB_BINLOG_EXPIRE_SECONDS`) and a primary with no replica purges it (`DB_BINLOG_PURGE_MIN_REPLICAS=0`) | the data disk stops filling; point-in-time recovery reaches back 7 days, not further: raise the value if your backups rely on binary logs |
| Every compose service drops all Linux capabilities and adds back what it needs; `docker_policy_cortex` sits between Cortex and the Docker proxy in `log` mode | containers are recreated; a custom volume with unusual ownership may need attention (table in `docs/operations/deploy.md`) |
| A report that failed (or is running) no longer replaces an older successful one of the same analyzer on the same observable | after a redo, a flaky analyzer no longer erases what it found: verdicts of redone cases can differ from before |
| The redo button hands the mail to the AI again | a case whose first AI job failed can now be recovered by hand |
| `GET /api/submissions/<id>/` no longer returns `report_full` in `analyzer_reports` | integrations that read it must ask `?include=report_full` |
| Health checks on the UI, the Docker proxy and ChromaDB; the disk-space check logs | `docker ps` shows `healthy`; a filesystem above 80% is logged, nothing is mailed until `observability.disk.alert_email` is set |
| A tenant of a free host (`alice.github.io`, `x.pages.dev`) is its own domain in the link, look-alike and company-domain checks | an allow or deny entry for the platform itself (`github.io`) no longer covers its tenants: run `python manage.py check_shared_host_lists` (read-only) before upgrading and replace what it lists with the names you mean |
| `CHROMADB_VERSION` is 1.5.9 in `.env.example` | an existing `.env` keeps its value |

New optional `.env` keys: `DB_BINLOG_EXPIRE_SECONDS`, `DB_BINLOG_PURGE_MIN_REPLICAS`, `DOCKER_POLICY_MODE` (`log`, then `enforce` once `docker logs docker_policy_cortex` shows no `would_deny`), `DOCKER_POLICY_EXTRA_IMAGES`. New optional settings: `SECRETS_MASTER_KEY` (store connector secrets encrypted in the database without Vault), `app.secure_redirect_exempt`, the four bucket names under `storage.s3`.

## Switch on, in this order

Everything below is off by default, so the upgrade itself changes no verdict by these features.

| Step | Setting | Look at | Docs |
|---|---|---|---|
| 1. Say which mail servers you trust | `scoring.trusted_authserv_ids` (the authserv-id of your own gateway) | a mail's `authentication_results` marked `trusted` | `docs/operations/mail-signals.md` |
| 2. Facts, no weight | connectors `mail_signals`, `url_evidence`, `domain_intel` (RDAP is a second switch) | the notes in the case report | `mail-signals.md`, `url-evidence.md`, `domain-intel.md` |
| 3. Attachments | connector `attachment_checks` (weight 0.1) | cases with attachments; fix the weight in Settings > Analyzer scoring if needed | `attachment-checks.md` |
| 3b. Conversation checks | connector `mail_consistency` (records only; set `authentication.ldap` for the display-name check) | the facts in the case report; review them for a few weeks before anything counts | `mail-consistency.md` |
| 4. Living verdict, log mode | `scoring.recheck_mode = log` | the dashboard panel "Analysed again": how many cases would change and in which direction; the analyzer jobs per day against `scoring.recheck_daily_cap` (2000); external analyzer quotas | `docs/components/backend/case_handler.md` |
| 5. Living verdict, applied | `scoring.recheck_mode = enforce`, after one to two weeks of step 4 | reporters receive an "analysed again" mail when a verdict is raised | same |
| 6. AI recovery | `scoring.ai_recovery_mode = log` for a few days, then `on` | the log line "would retry the AI on cases ..."; needs `ai_model` enabled and a healthy inference server | same |
| 7. Disk alert | `observability.disk.alert_email`, and the volumes to watch (`docs/operations/disk-monitoring.md`) | the first mail | `disk-monitoring.md` |
| 8. SOC tools | connectors `pattern_watch`, `hypercare`, the blocklist feed token | the Settings pages of each | `pattern-watch.md`, `hypercare.md`, `blocklist-feed.md` |

The AI recovery and the living verdict's `enforce` mode mail reporters and update MISP, the SIEM and XSOAR: tell the entities that an "analysed again" mail exists before you turn them on.

## Rolling back

Redeploy the previous image tags (`deployment/.env`) and run `make deploy`. The schema is not rolled back: the new tables and columns stay, unused, and the older code ignores them. Restore the backup only if something else went wrong.

## Known limits

An XSOAR incident that already exists is not updated by a reassessment; a downgrade found by a re-analysis is recorded but never applied; the living verdict covers URLs, domains, IPs and hashes, not the file sandbox or the AI vote; Traefik has no health check until `ping` is enabled in its static configuration.
