# YARA check, part 2: rules in the web interface

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** A page to write, try and switch on YARA rules that `base.yara` uses.

**Spec:** docs/specs/2026-12-25-yara-block-design.md (part 2)

## Global Constraints

- `manage_workflows`. A rule is saved only if it compiles (no `include`). At most 200 rules of 20 KB.
- Every change keeps its author, date and text. A stale save is refused (409).
- "Try on a case" needs analyst access to that case, holds the scan limits, writes nothing, shows no mail text.

## Review Focus

- A user without the permission, or without analyst access to the case, gets nothing.
- A saved or edited rule is used by the next run, in every process; a deleted or disabled one is not.
- A rule's error text and name cannot inject into the page, results or logs.
- A slow or huge rule cannot hold a web worker past the limits.

## Tasks

- [ ] 1. Models `YaraRule`, `YaraRuleChange`, migration 0004; `load()` reads enabled web rules as `web/<name>`; API `yara-rules/`, `yara-rules/<id>/`, `yara-rules/try/`. Tests first: `api/tests/test_yara_rules_api.py`.
- [ ] 2. Page `/workflows/yara`, linked from Workflows. Tests first: `pages/__tests__/YaraRulesPage.test.tsx`.
- [ ] 3. Docs, changelog, browser check `yara-rules-page.md`.
