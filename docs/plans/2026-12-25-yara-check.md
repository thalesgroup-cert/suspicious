# YARA check, part 1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** `base.yara` scans attachments, files inside archives and the bodies with the shipped rules and the folder's rules.

**Architecture:** `workflows/yara_scan.py` loads and caches compiled rule files and scans one buffer; the check in `workflows/checks.py` picks what to scan, reusing `unpack`. Shipped rules in `workflows/yara/`.

**Tech Stack:** `yara-python==4.5.4`.

**Spec:** docs/specs/2026-12-25-yara-block-design.md (part 1 only)

## Global Constraints

- Points 0 to 15 per rule, default 4; group `yara` capped at 15. Outputs `matches`, `points`.
- 5 s per scan, 20 s per mail, 10 MB per file. No `include`.
- Rule names only in results. No match adds nothing.

## Review Focus

- A timeout, a skipped file or a broken rule source is never "nothing matched".
- No matched string, attachment name or mail text reaches a result or a log (`console` module included).
- A folder laid out for Cortex (`index.yar` with includes) still works.
- A changed rule file is picked up without a restart.
- A rule cannot read files outside its source.

### Task 1: Scanner, check, shipped rules, mount

**Files:** `workflows/yara_scan.py`, `workflows/yara/shipped.yar`, `workflows/checks.py`, `workflows/facts.py`, `workflows/tests/test_yara.py`, `workflows/tests/test_starter.py`, `requirements.txt`, `deployment/compose_apps.yaml`, `settings-sample.json`, docs, CHANGELOG, browser check.
**Produces:** `load() -> tuple[list[tuple[str, yara.Rules]], list[str]]` (source label and rules; files that did not load); `scan(sources, data, name, deadline) -> list[tuple[str, int]]` (label, points), raising `yara.TimeoutError`; check `base.yara`.

- [ ] Failing tests, implement, `ww test backend --raw workflows api.tests.test_workflows_api`, commit.
