# Judging extracted indicators: plan

> Executed inline with superpowers:executing-plans.

**Goal:** see a mail's findings on the case page, mark each real or not, collect them without changing analysis, count.

**Spec:** [design](../specs/2026-12-26-ioc-findings-review-design.md). Values, rules and permissions are there.

## Global constraints

- `old` and `record` give the same artifacts. An extractor failure never stops a mail.
- Values are plain text on screen, never links. The command prints counts, never values.
- UI strings in American spelling; a browser check file ships with the page change.

## Review focus

- A `record` mail that is a `.msg`, or has a QR code: artifacts unchanged, findings saved.
- A value seen in several places: one row, strongest decision.
- A finding id of another case's mail: 404. A case outside the scope: 404.
- 500 values on one mail: the page stays usable.
- Marks on a value a later extraction drops: kept in the table, left out of the count.

## Tasks

### 1. Record mode and the review table (`ioc_extract`, `services.py`, `email_handler.py`, `settings/options.py`)
- `store.mode() -> "old" | "record" | "new"`; `store.enabled()` stays "is new"; `store.saves() -> bool`.
- `EmailObservablesService._recorded(filepath) -> list | None` in record mode; artifacts untouched.
- Model `Review(indicator, mail, real, reviewer, updated_at)`, migration `0002`; `purge_orphans` keeps reviewed ones.
- Tests in `ioc_extract/tests/test_store.py`: record artifacts equal old; findings saved; error harmless; QR saved;
  review survives re-save and purge.

### 2. API (`api/views/ioc_findings.py`, `api/urls.py`)
- `store.rows(mail) -> list[dict]` (id, kind, value, places, decision, reason, real); `store.review(mail, indicator_id, real, user) -> bool`.
- `GET investigations/<case_id>/findings/` (investigate), `PUT investigations/<case_id>/findings/<indicator_id>/` (edit_case).
- Tests in `api/tests/test_ioc_findings.py`.

### 3. Count (`ioc_extract/management/commands/ioc_review_stats.py`)
- By type and decision, and by place: judged, real, not real; old-too or only-new, old read as `ioc_compare` does.
- Test in `ioc_extract/tests/test_review_stats.py`.

### 4. Page (`suspicious-ui`, `FindingsSection.tsx`, `api.ts`, `InvestigationOverview.tsx`)
- `<FindingsSection caseId canEdit />` after the Artifact section; test `FindingsSection.test.tsx`.
- Browser check file, CHANGELOG, backlog, `ioc_extract` notes.
