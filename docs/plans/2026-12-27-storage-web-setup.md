# Storage Setup From The Web Page Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:executing-plans.

**Goal:** superusers set object storage on Settings > Storage.

**Spec:** `docs/specs/2026-12-27-storage-web-setup-design.md`

## Global Constraints

- `PUT /api/settings/storage/` is superuser only; a secret is never returned or logged.
- Secrets: `integrations.storage.s3_secret_key`, `integrations.storage.gcs_service_account_json`; old paths read while empty.
- An empty or unreadable stamp keeps the current clients. Installs that never use the form behave as before.

## Review Focus

1. A database or cache outage while a worker runs: it keeps its client, it does not fall back to file settings.
2. A save refused (test failed, not confirmed, secret store down) changes nothing.
3. Secrets still in `settings.json` or `.env`: never copied into the database row.
4. A saved S3 secret after a deploy changes the endpoint: not sent to the new endpoint.
5. A forged, expired or foreign avatar token: nothing is streamed.

### Task 1: Rebuild on a new stamp (`common/storage/registry.py`, `suspicious/storage_backends.py`)

`registry.build(name, cfg, presign)` builds an uncached store. `get_store` clears its cache when
`get_config("storage.saved")` is non-empty and differs from the one built with. `MinioMediaStorage` asks
`get_store()` and `common.branding.media_bucket()` each time, unless a client or bucket was injected.
Tests in `common/tests/test_storage_registry.py`.

### Task 2: Secret paths (`settings/config.py`)

`MOVED_SECRETS` gains both storage secrets; `SECRET_SERVER["storage.s3"] = ("secret_server", "endpoint")`;
a moved secret with no server entry reads the new path, then the old, then the file.
Tests in `settings/tests/test_storage_setup.py`.

### Task 3: Read and save (`settings/storage_setup.py`, `settings/storage_status.py`, `api/views/storage_status.py`)

`current() -> dict` (provider, s3, gcs, buckets, has_secret_key, has_service_account_json, locked,
can_save_secrets); `save(sent: dict, user) -> None` raising `ValueError`, `NeedsConfirmation`,
`TestFailed(rows)`. `storage_status.run(store, buckets, feeder) -> rows` and `bucket_rows(names)` shared
with the Test button. GET adds `form` for superusers; PUT saves (400, 409 `{confirm}`, 503).
Tests in `api/tests/test_storage_setup.py`.

### Task 4: Avatars through the backend (`profiles/profiles_utils/avatar_storage.py`, `api/views/profile*`, `api/urls.py`)

`avatar_url(key) -> "/api/profile/avatar/file/?token=…"` (TimestampSigner, 1 h); `AvatarFileView` streams it.
`presigned_avatar_url` and `generate_presigned_url` go.

### Task 5: The form (`suspicious-ui/.../StoragePanel.tsx`, `StorageForm.tsx`, `api.ts`)

Shown when GET returns `form`. Secrets empty with "Leave empty to keep the saved one."; 409 shows the
warning and a "Save anyway" button; a failed test lists the failing buckets; the `AI_BUNDLE_HOSTS` line
when the storage host is not `rustfs:9000`.

### Task 6: Documentation

`CONFIG.md`, `CHANGELOG.md`, `docs/testing/browser-checks/storage-status.md`.
