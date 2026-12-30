# Unpack block Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** A workflow check, `base.unpack`, that opens attached archives in memory and reports what is in them.

**Architecture:** `workflows/unpack.py` turns bytes into inner files plus the reasons something stayed shut; the check in `workflows/checks.py` judges the inner files with the attachment findings.

**Spec:** docs/specs/2026-12-24-unpack-block-design.md

## Global Constraints

- Standard library only; nothing written to disk, nothing executed, no calls out.
- Depth 3, 200 files per attachment, 50 MB unpacked per mail, 10 MB per inner file, 20 passwords. Sizes counted while reading.
- No inner file name, password or mail text in a result.
- Live verdicts, the starter workflow and published workflows unchanged.

## Review Focus

- A bomb (ratio, nesting, many entries, bzip2/LZMA member) costs bounded memory and time.
- Anything not opened is never reported as a clean answer.
- A damaged archive costs its own result, not the run.
- An Office document is not unpacked; a `.tar.gz` is not "nested".
- The same finding from `base.attachments` and `base.unpack` counts once.

### Task 1: Extractor

**Files:** `workflows/unpack.py`, `workflows/tests/test_unpack.py`
**Produces:** `archive_kind(data) -> str` ("zip"|"gzip"|"tar"|"unsupported"|""); `unpack(data, name, passwords, budget) -> Unpacked(files: list[tuple[str, bytes]], nested: bool, shut: set[str])`, `shut` from {"password","format","limit","damaged"}; `Budget(bytes_left)` shared per mail.

- [ ] Failing tests, implement, `ww test backend --raw workflows.tests.test_unpack`, commit.

### Task 2: Check

**Files:** `workflows/checks.py`, `workflows/facts.py`, `workflows/tests/test_unpack.py`, `docs/components/backend/workflows.md`, `docs/testing/browser-checks/unpack-block.md`, CHANGELOG
**Produces:** check `base.unpack` with outputs `points, files, links: int; executable, nested, not_opened, deny_listed: bool`; one result per archive, labeled like `base.attachments`; a FAILED result for what stayed shut.

- [ ] Failing tests, implement, `ww test backend --raw workflows api`, commit.
