# MISP lookup block Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** A workflow check, `connector.misp`, that says whether someone other than Suspicious flagged a value of the mail in our MISP.

**Architecture:** `workflows/misp_lookup.py` sends one `attributes/restSearch` and filters the answer; the check in `workflows/checks.py` maps it to items.

**Spec:** docs/specs/2026-12-24-misp-lookup-block-design.md

## Global Constraints

- Primary instance, one request per run, 10 s timeout, no redirects, no retries.
- `to_ids` only, warninglists enforced, own events ignored by name, older than a year worth half.
- No event name, comment or tag in a result. "Not found" is `no data`.

## Review Focus

- A Suspicious event must never count, whatever form its attribute takes.
- A failed, cut or odd answer is never read as "not listed".
- Company and allow-listed values are not sent.
- The API key reaches only the configured address and no result or log.
- Composite attributes (`filename|sha256`) still match.

### Task 1: Lookup and check

**Files:** `workflows/misp_lookup.py`, `workflows/checks.py`, `workflows/facts.py`, `workflows/tests/test_misp_lookup.py`, `workflows/tests/test_starter.py`, docs, CHANGELOG
**Produces:** `lookup(values, config) -> tuple[dict[str, list[tuple[str, bool]]], bool]` (lower-cased value → (event id, old) pairs; whether the answer was cut); check `connector.misp`, outputs `hits, points: int`.

- [ ] Failing tests, implement, `ww test backend --raw workflows`, commit.
