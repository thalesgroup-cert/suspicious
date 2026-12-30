# Feeder Upload Links Implementation Plan

> Executed inline, TDD per task, one whole-branch review at the end.

**Goal:** a feeder configured by the backend holds no storage key; the backend checks each upload before the scanner
sees it.

**Spec:** [design](../specs/2026-12-27-feeder-upload-links-design.md)

## Global Constraints

- Three endpoints, `feeder` group only, not throttled. Links signed with `get_store()` (the internal endpoint), 15 minutes.
- Limits (raised after the branch review): 10000 files; total 40 x `feeder.max_total_mb` MiB, never under 1 GiB.
- A feeder with its own `config.json` keeps working unchanged.
- Nothing is pushed or merged.

## Review Focus

- A retried or colliding submission id never loses a mail: "already committed" is a failure, not a success.
- An empty file uploads (no chunked PUT).
- A missing feeder bucket does not log an error every scan.
- A last-good cache from before the upgrade, with keys, still starts.
- Proxy variables in the feeder container do not reroute storage requests.

## Tasks

### 1. One default for the shared bucket
`common/storage/buckets.py`: `feeder_bucket() -> str` (`storage.s3.feeder_bucket` or `suspicious-feeder`), used by
`layout.resolve_submission_location` and `tasp/cron/fetch_emails`; the scan returns quietly when the bucket is absent.

### 2. Endpoints and no key in the feeder configuration
`api/views/feeder_upload.py`, `api/urls.py`:
- `POST feeder/submissions/<id>/upload-links/` `{"files": [rel]}` → `{"links": {rel: url}}`
- `POST feeder/submissions/<id>/commit/` `{"files": [rel], "reported_by": str, "reporter_note": str}` → `{}`
- `GET feeder/storage/` → `{"ok": bool, "images": {slot: url}}`
- Errors `{"detail", "code"}`: 400 `bad_name` / `too_many` / `too_large` / `missing`, 409 `committed`.

`ServiceConfigView`: scope `feeder` carries no `storage.s3.access_key` / `secret_key`.
Test `api/tests/test_feeder_upload.py`, with `FakeStore`, including commit then scanner read.

### 3. Feeder
- `classes/services/backend_storage.py`: `BackendStorage(url, token)` with `connect()`, `probe()`,
  `read_bytes(bucket, object_name)`, `store(submission_dir, submission_id, reported_by, reporter_note)`;
  `Refused(Exception)` for `too_many` / `too_large`.
- `MinioConfig.via_backend: bool = False`, set by `_api_to_feeder_json` with empty keys.
- `main.Runtime._services` builds `BackendStorage` as both store and sink when `via_backend`; a `Refused` upload gets
  the over-limit reply and the mail is marked read.
- Tests `tests/test_backend_storage.py`.

### 4. Docs and end to end
CHANGELOG, `docs/plans/security-backlog.md`, CONFIG and feeder README where they describe the keys, spec status.
One made-up report through GreenMail on dev becomes a case.
