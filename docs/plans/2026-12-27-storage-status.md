# Storage status page Implementation Plan

> **For agentic workers:** use superpowers:executing-plans.

**Goal:** Settings > Storage shows the object storage in use and tests every bucket.

**Spec:** [design](../specs/2026-12-27-storage-status-design.md)

## Global Constraints

- No secret in any answer or log. The test creates no bucket. UI text in American English.

## Task 1: backend

**Files:** create `settings/storage_status.py`, `api/views/storage_status.py`, `api/tests/test_storage_status.py`;
modify `api/urls.py`.

**Produces:** `describe() -> {"provider", "endpoint", "public_address", "region", "secure", "buckets": [{"purpose", "name"}]}`;
`check() -> {"error": str, "buckets": [{"purpose", "name", "result": "ok"|"missing"|"failed"|"skipped", "detail": str}]}`.

- [ ] Failing tests: permissions; no secret in GET; ok/missing/denied per bucket; no bucket created; probe removed;
  stops after no answer; refused signed upload fails the feeder bucket; a store that cannot be built.
- [ ] Implement, run, commit.

## Task 2: page

**Files:** create `features/settings/components/StoragePanel.tsx` and its test; modify `api.ts`, `sections.tsx`;
add `docs/testing/browser-checks/storage-status.md` (and README line), CHANGELOG, security backlog.

- [ ] Failing test: values and buckets shown, Test shows results. Implement, run, commit.

## Review Focus

- A secret that reaches the browser through an unexpected settings field.
- A probe file left behind.
- A page that hangs when the store is down.
