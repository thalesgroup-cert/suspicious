# case_handler

Case CRUD and lifecycle.

## Case shapes and integrity rules

Allowed shapes:

1. A mail alone.
2. A file, optionally with that file's own hash. This pair is deliberate (97 prod cases).
3. ip/url/hash IOCs without a mail or file.
4. An observable group alone.

The shape guard only warns: for any unexpected shape `CaseCreator` logs `Case <id> has an unexpected shape: <shape>` (WARNING). The one combination the database refuses is a group case that also has a mail/file or IOC-bundle link (`case_group_excludes_other_roads_chk`); `_attach_observable_group` would raise `IntegrityError` there (no current caller does this).

There is intentionally no "exactly one road per case" constraint, because of the file + hash pair.

Database constraints:

- `case_group_excludes_other_roads_chk`: a group case has no mail/file or IOC-bundle link.
- `caseartifact_one_target_chk`, `observablegroupartifact_one_target_chk`, `casehasfileormail_one_target_chk`, `casehasnonfileiocs_one_target_chk`: exactly one target set.
- `AnalyzerReport` one-target CHECK: deferred (see [models-guide](models-guide.md)).
- Unique allow/deny entries: `uniq_allowlistdomain_domain`, `uniq_denylistdomain_domain`, `uniq_campaigndomainallowlist_domain`, `uniq_allowlistip_ip`, `uniq_allowlistfile_hash`.

## Verdict history

`CaseVerdict` keeps every verdict a case has had: `results`, `score`, `confidence`, a `reason` (`initial`,
`recheck`, `analyst`, `challenge`) and `sources` (what changed since the previous one; empty for `initial`).
`Case.results`, `final_score` and `final_confidence` still hold the current verdict and are what the API and
the UI read. `reconcile_case_core` writes the `initial` row with `record_verdict(case)` right after scoring,
before the case becomes `FINALIZED`. The other reasons are written by the living-verdict work as it lands.
Rows are deleted with the case.

## Re-analysis of finalised cases (living verdict, log mode)

A link that is clean when a mail is reported can be weaponised later. `case_handler/recheck.py` re-analyses a
finalised case after a delay and records what the verdict would be. It is off by default.

| Setting (`get_config`) | Default | Meaning |
|---|---|---|
| `scoring.recheck_mode` | `off` | `off`; `log`: re-analyse and record, apply nothing; `enforce`: also apply an escalation |
| `scoring.recheck_stages_hours` | `[1, 24, 72]` | when each re-analysis is due after finalisation (at most 5, sorted) |
| `scoring.recheck_daily_cap` | `2000` | analyzer jobs the rechecks started in the last 24 hours (a mail with many links runs dozens per recheck); once reached, due rows wait for the next tick, and the recheck that crosses it is allowed to finish |

- **Planning.** `reconcile_case_core` calls `plan_safely(case)` after the case is `FINALIZED`: one `CaseRecheck` row per stage (unique per case and stage). A case is not planned when it is an exercise, was decided by someone (`Dangerous`, `AllowListed`, `Failure`, an analyst's review, a challenge), is contested, or has no URL, domain, IP or hash.
- **Starting.** The beat task `run_rechecks` (every 5 minutes) takes the due `planned` rows with `select_for_update(skip_locked=True)`, checks eligibility again (when several stages of one case are due together, after an outage, only the latest runs and the others are skipped as `superseded`), and calls `engines.dispatch(..., force=True)` for each observable, chosen by the same URL planner as at submission. An engine that caches offers `start_forced` (the Cortex connector sends `force=1`); the others start normally. The ledger rows it filed carry `CaseAnalyzerJob.recheck`. No Celery `countdown` is used: it would be redelivered past the Redis visibility timeout.
- **Settling.** A finalised case is no longer reconciled, so the same task refreshes the open ledger rows of a running recheck through their engines; when none is left, `score_process.replay` scores the case without keeping a write and `CaseRecheck.outcome` gets `before`, `after` and `changed`. `fail_stale_jobs` closes a row that never finishes.
- **Reading it.** `CaseRecheck.outcome` (state `done`). `skipped` rows say why in `outcome.reason` (`verdict-dangerous`, `exercise`, `not-finalised`, `no-observables`, `no-jobs`, `superseded`).

Scoring takes the newest report per analyzer and observable, so the new reports replace the old ones in the would-be verdict and the first analysis stays stored. A new report that failed (a timeout, a rate limit) or is still running does not replace an older one that succeeded (`cortex_job/cortex_utils/latest.py`, used by every place that picks the newest): the analyzer keeps what it found. An analyzer that never succeeded keeps its newest report, so a failure is still seen as a failure.

### Enforce mode

With `scoring.recheck_mode = enforce`, a finished recheck whose would-be verdict is an **escalation** (the case was Safe,
Inconclusive or Suspicious and would now be Suspicious or Dangerous) is applied: under the same per-case lock `reconcile_case`
uses, `CortexAnalyzerReports.get_report` scores the case for real, a `CaseVerdict` row (`reason = recheck`, `sources` holding
the recheck, its stage and the previous verdict) is written, and `case_reassessed` is emitted, which makes `smtp_notify` mail the
reporter. Nothing else changes: a downgrade, Safe to Inconclusive, a case an analyst reviewed or a person challenged meanwhile,
and a case whose lock is held (`apply_error: busy`) are recorded in `CaseRecheck.outcome` and left as they are. A failure while
applying rolls back and is recorded as `apply_error`.


## AI recovery

When the inference server is down or times out, a mail's AI job fails, the AI vote is missing and the case finalises as
Inconclusive (`analysis-incomplete`). `case_handler/ai_recovery.py` retries the AI on those cases, so nobody has to notice
and press "redo analysis". It is off by default.

| Setting (`get_config`) | Default | Meaning |
|---|---|---|
| `scoring.ai_recovery_mode` | `off` | `off`; `log`: only log the cases it would retry; `on`: retry |
| `scoring.ai_recovery_days` | `3` | how long after finalisation a case is still retried |

The beat task `recover_missing_ai` runs every 10 minutes. A case is retried when it is finalised, Inconclusive or Failure
with `results_ai` Inconclusive, no analyst reviewed it and nobody challenged it, it has no `AiAssessment`, its mail has a
readable archive, and the AI ledger shows that it never ran or that its last job failed. It is left alone when a job is in
flight, when the last job succeeded without an answer (a placeholder or a calendar invitation: no vote is right), after
3 AI jobs in all, and for 15 minutes times the attempts so far after a failure. Before it hands the mail to the AI it checks
that the `ai_model` connector is enabled and its server answers (`health_check`), so an outage costs no attempt; at most 20
cases per tick.

When the AI has answered after the case's latest verdict, the same task scores the case again under the case lock
(`case_handler/reassess.py`, which the living verdict's enforce mode uses too), writes a `CaseVerdict` row (reason
`recovery`, with the AI job and the previous verdict) and, if the verdict changed, emits `case_reassessed`: the reporter
gets the "analysed again" mail and MISP, the SIEM and XSOAR hear of it. A case whose AI failed again keeps its verdict and
nobody is mailed. This second half runs whatever the mode, so an answer that arrives after the mode was turned off is applied.
