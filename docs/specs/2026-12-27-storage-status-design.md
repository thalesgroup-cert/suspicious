# Storage status page with a Test button (object storage stage 3): design

Approved on 2026-12-27.

## Why

Nothing in the UI shows where files go. `health()` only lists buckets: it can pass while one bucket refuses writes,
and fail on a key that is limited to its own buckets.

## Approaches

1. **Write, read and delete a small file in each bucket, plus one upload through a signed link to the feeder
   bucket.** Finds what would actually break. Writes into real buckets for a moment; a bucket with versioning or
   retention keeps a trace. **Picked.**
2. Look only (bucket exists and can be listed). Writes nothing, misses a key that cannot write.
3. Show `health()`. Almost no work, with the weaknesses above.

## Design

- **Settings > Storage**, for holders of `manage_feeder` (Admins and superusers), as Outgoing mail.
- `GET /api/settings/storage/`: provider, endpoint, public address, region, TLS, and each bucket with its purpose.
  Only those fields: no key or credential is ever returned.
- `POST /api/settings/storage/test/`: one result per bucket, `ok`, `missing`, `failed` (with access denied, no
  answer, ...) or `skipped`. The test never creates a bucket; a missing one is created on first use. After the
  first bucket that gets no answer, the rest are skipped, and the whole test stops after 60 s. The test file is
  `_storage-test/probe` in each bucket and is deleted; a delete that is refused is its own result. The case reports
  bucket is listed while the Markdown report connector is on.
- The page changes nothing: storage is set in `settings.json` or `.env`.
- The test runs from the backend, so it cannot tell whether browsers reach the public address. The page says so.

Not goals: editing the storage settings, moving files (stage 5), probing optional capabilities.
