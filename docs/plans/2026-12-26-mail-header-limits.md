# Mail header limits Implementation Plan

> **For agentic workers:** use superpowers:executing-plans. Steps use checkbox syntax.

**Goal:** a mail with headers beyond normal size becomes a "check by hand" case without being fully parsed.

**Architecture:** one stdlib-only module checks sizes and builds a stand-in mail. Each intake calls it first and the
rest of the pipeline is unchanged. Case creation recognizes the stand-in and starts no analyzer.

**Tech Stack:** Python stdlib `email` (compat32), Django, Celery, the feeder package.

**Spec:** `docs/specs/2026-12-26-mail-header-limits-design.md`

## Global Constraints
- One header at most 16 KB; headers over 2 KB add up to at most 64 KB; nesting depth 5.
- No cutting or rewriting of an accepted mail. No own MIME reader.
- A refused mail is never Safe.
- Made-up test mails only; neutral commit messages; no commit trailers.

## Review Focus
- An oversized mail with an allow-listed sender must still not be Safe.
- A mail that only looks like a stand-in (small `original-mail.bin`) is analyzed as usual.
- A From or Subject that is itself the oversized header: the stand-in is built quickly and stays valid.
- An oversized mail attached to a normal reporter mail: the reporter still gets the reply.
- An `.msg` whose stored headers are oversized is refused before conversion.

---

### Task 1: the check and the stand-in
**Files:** Create `Suspicious/Suspicious/common/mail_limits.py`, `common/tests/test_mail_limits.py`.
**Produces:** `MAX_HEADER=16384`, `LONG_HEADER=2048`, `MAX_LONG_TOTAL=65536`, `MAX_DEPTH=5`,
`ORIGINAL_NAME="original-mail.bin"`, `oversized_headers(raw: bytes) -> bool`, `stand_in(raw: bytes) -> bytes`,
`wrapped_stand_in(raw: bytes) -> bytes` (reporter's From, stand-in attached as `message/rfc822`),
`is_refused_stand_in(raw: bytes) -> bool`, `guard(raw, wrap=False) -> bytes` (raw itself when accepted).
- [ ] Tests: each limit at and one past the boundary; a long header inside an attached mail; depth; a normal mail is
  returned unchanged (same object); stand-in keeps the original bytes and cuts From and Subject to 500; 1 MB hostile
  From and Content-Type each answer within 20 s; `is_refused_stand_in` false for a small `original-mail.bin`.
- [ ] Run, watch fail, implement, run, commit.

### Task 2: web upload and Outlook files
**Files:** Modify `case_handler/case_utils/form_handlers/mail/mail_form.py`, `converters.py`; test
`case_handler/tests/test_mail_form_limits.py`.
**Produces:** `oversized_msg(path: str) -> bool` in `converters.py` (stored transport headers, subject, to, cc, sender).
- [ ] Tests: an oversized `.eml` upload reaches the parser as the stand-in; an oversized `.msg` is not converted and
  becomes the stand-in; normal uploads unchanged.
- [ ] `handle()` rewrites `user_submission.eml` with `guard(bytes)` before `BytesParser`. Run, commit.

### Task 3: case creation
**Files:** Modify `mail_feeder/global_submission/gsubmission.py`, `cortex_job/cortex_utils/reconciliation.py`; test
`mail_feeder/global_submission/tests_refused.py`.
**Produces:** `NOT_ANALYZED` text prefix in `common/mail_limits.py`.
- [ ] Tests: a stand-in gives a case with no `CaseAnalyzerJob`; after `reconcile_case_core` it is `Failure` with the
  description starting `NOT_ANALYZED`; the same with an allow-listed sender is not `Safe`; a normal mail dispatches.
- [ ] `process_single_email` sets `instance.not_analyzed` from the `.eml`; `_handle_common_tasks` marks the AI missing,
  sets the description and `dispatched_at`, queues `reconcile_case`, starts nothing; `finalise` keeps a description
  that starts with `NOT_ANALYZED`. Run, commit.

### Task 4: email feeder
**Files:** Create `email-feeder/classes/services/mail_limits.py` (same code), `email-feeder/tests/test_mail_limits.py`;
modify `classes/services/mailbox_service.py`.
- [ ] Tests: an oversized fetched mail yields one submission for the reporter with the stand-in; an oversized attached
  mail too; an oversized attached `.msg` is refused before conversion.
- [ ] `process_inbox_email` runs `guard(msg_bytes, wrap=True)` before the first parse. Run, commit.

### Task 5: mailbox sync, task limits, docs
**Files:** Modify `connectors/contrib/ai_model/imap_sync.py`, `tasp/tasks.py`, `connectors/tasks.py`, `CHANGELOG.md`, the
spec; tests beside each.
- [ ] Tests: `_review_mail` returns None for an oversized mail without the full parser; the mail-reading tasks carry
  `soft_time_limit` and `time_limit` (600/660; `fetch_emails`, which handles a whole backlog, 3600/3660).
- [ ] Implement, changelog, spec notes, run the full suites, commit.
