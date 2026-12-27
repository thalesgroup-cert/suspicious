# Object Storage Without Stored Keys Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:executing-plans.

**Goal:** S3 and GCS deployments can sign in with their platform identity, including a sovereign GCS domain.

**Spec:** `docs/specs/2026-12-27-storage-keyless-design.md`

## Global Constraints

- `storage.s3.credentials`: `keys` (default) or `platform`; anything else is a `StorageConfigError`.
- `platform` needs `secure` true, and `public_secure` true for signed links.
- `storage.gcs.universe_domain` is optional. Existing installs need no change. No secret is shown.

## Review Focus

1. `secure` given as the string `"false"` in settings.json: treat as not secure, never as true.
2. `platform` with stale keys still stored: the keys are not used.
3. No platform identity available: the Storage test says "access denied", it does not crash.
4. `universe_domain` with a service account key of another universe: a clear failure, not a silent wrong host.
5. `credentials` written with capitals or spaces: accepted as GCS accepts it.

### Task 1: S3 platform sign-in (`common/storage/s3.py`, `common/tests/test_storage_s3.py`)

`S3Store.from_config` reads `credentials`; in `platform` it passes `access_key=None, secret_key=None` to boto3.
Tests: platform passes no keys even when some are stored; default and `keys` pass them; `keys` without a key
raises `KeyError`; unknown mode and insecure platform raise `StorageConfigError` (also `"false"`, also
`public_secure` false for the presign store).

### Task 2: GCS universe domain (`common/storage/gcs.py`, `common/tests/test_storage_gcs.py`)

`client_options` carries `universe_domain` and/or `api_endpoint`. Test: with `s3nsapis.fr` and a key of that
universe, a signed link's host is `storage.s3nsapis.fr`.

### Task 3: Old scanner (`tasp/cron/models.py`, `tasp/tests/test_cron_config.py`)

`MinioConfig.access_key` / `secret_key` become `Optional[str] = None`. Test: `load_config` with a `storage.s3`
section without keys.

### Task 4: Storage page (`settings/storage_status.py`, `StoragePanel.tsx`, `api.ts`)

`describe()` adds `sign_in` (the mode: S3 default `keys`, GCS default `adc`) and `universe_domain`.
The panel shows "Sign-in" and "Universe domain" rows. Test in `api/tests/test_storage_status.py` and
`StoragePanel.test.tsx` if present, else the settings page test.

### Task 5: Documentation

`CONFIG.md` (both settings, permissions, the long-link limit), `CHANGELOG.md`, the browser check.
