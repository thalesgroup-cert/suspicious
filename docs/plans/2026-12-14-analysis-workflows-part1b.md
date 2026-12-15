# Analysis workflows, part 1b: the mail checklist

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add the missing steps of the mail checklist to the base checks and the starter mail workflow.

**Architecture:** Each step is one more entry in `workflows.checks.CHECKS`, reading only `Material`. Detectors that exist are called, not copied. The starter file gains the blocks and publishes a new version by itself.

**Tech Stack:** Django; standard library `html.parser` and `re`. No new dependency.

**Spec:** `docs/specs/2026-12-14-analysis-workflows-design.md`, "Mail checklist (part 1b)".

**Start only when part 1 is complete and reviewed.** Paths: `BE` = `Suspicious/Suspicious`, `WF` = `BE/workflows`.

## Global Constraints

- All Global Constraints of part 1 apply (no real mail in git, `compare` writes and calls nothing outside `workflows_*`, no push, no trailers, `ww test`, remove `gunicorn.conf.py`).
- A check reads `Material` only: no network, no renderer, no analyzer start.
- No fact note, output or detail holds body text, subject text or a form's content. `content_flags` returns excerpts in `detail`: use the flag name only.
- A check that raises or cannot read the message is `failed`, never "nothing found".
- New checks are wired parallel after `deny_listed`, with all three ways leading on; none may skip another check.
- Body text given to a regular expression is cut at 100,000 characters.
- Points are starting proposals; phishing_pot never chooses one.
- New fact groups and caps in `WF/facts.py`: `origin` 15, `link_text` 6, `shortener` 3, `qr` 3, `content` 12, `wording` 6.

## Review Focus

- Newsletters: tracked links showing the brand's address, hidden preheader, image-heavy layout. They may be Suspicious at most through several facts, never Dangerous from content alone.
- A forwarded or listed company mail failing DMARC at the gateway: Dangerous by design here; measure it before part 5.
- A plain-text mail: the HTML checks answer `done` with nothing, not `failed`.
- A hostile 40 MiB HTML part, deeply nested tags, unknown charset: seconds, and one failed check at most.
- A mail file: QR codes and "seen before" say `skipped`, and neither is required to reach a verdict.

---

### Task 1: Where the mail comes from (`base.origin`)

**Files:** Modify `WF/checks.py`, `WF/facts.py`, `WF/starter/mail.json`. Test `WF/tests/test_origin.py`.

**Interfaces:**
- Consumes: `collect_signals(msg, trusted_ids)` (`authentication_results`, `envelope`), `mat.company_domains()`, `registrable`.
- Produces: check `base.origin`, label "Where the mail comes from", required. Outputs `origin: str`, `points: int`.

Values: From not a company domain: `external`. From a company domain: `company` when a trusted header says `dmarc=pass`, `company_spoofed` when one says `dmarc=fail`, otherwise `unknown`. Both pass and fail: `company_spoofed`. No From: status `no_data`.

Facts, group `origin`: `company_spoofed` 9 (with `auth_dmarc_fail` 6 this is 15, Dangerous); `company_reply_elsewhere` 4 when the sender is a company domain and Reply-To is not (with `reply_to_differs` 2 this is Suspicious).

- [ ] **Step 1: Write failing tests:** the four values; an untrusted `dmarc=fail` gives `unknown` and no fact; no configured server gives `unknown`; a subdomain of a company domain counts; the spoofed mail through `runner.execute` is Dangerous.
- [ ] **Step 2: Run** `ww test backend workflows.tests.test_origin`. Expected: fails.
- [ ] **Step 3: Implement**, and add the block `origin` first after `deny_listed` in the starter.
- [ ] **Step 4: Run** `ww test backend workflows`. Expected: all pass.
- [ ] **Step 5: Commit:** `feat(workflows): say where a mail comes from`

### Task 2: Links that hide where they go (`base.link_text`, shorteners)

**Files:** Modify `WF/checks.py`, `WF/facts.py`, `WF/material.py` (a `bodies(msg) -> tuple[list[str], list[str]]` of HTML and plain parts, attachments left out), `WF/starter/mail.json`. Test `WF/tests/test_link_text.py`.

**Interfaces:**
- Consumes: `mail_feeder.mail_utils.link_mismatch.find_link_mismatches(html)`; the case's `Mail.content_flags` entry `qr_code`.
- Produces: check `base.link_text`, label "Shown address and QR codes", required. Outputs `mismatches: int`, `qr_code: bool`, `points: int`. `bodies()` for tasks 3 and 4.

Facts: `shown_address_differs` 6, once per mail, note naming the two registered domains only; `qr_code` 3, note without the decoded text; in `base.links`, `shortened_link` 3 (group `shortener`) for the hosts `bit.ly tinyurl.com t.co goo.gl ow.ly is.gd buff.ly rebrand.ly cutt.ly rb.gy shorturl.at t.ly`. A mail file has no QR reading: `qr_code` false and detail "QR codes are not read from a mail file". Links found in QR codes are already case items.

- [ ] **Step 1: Write failing tests:** shown `https://bank.example` to another site; "Click here" gives nothing; a gateway-rewritten link is judged on the original; a case with a `qr_code` flag; a mail file; a shortened link; no note holds the decoded QR text or the URL path.
- [ ] **Step 2: Run** `ww test backend workflows.tests.test_link_text`. Expected: fails.
- [ ] **Step 3: Implement.** No renderer call.
- [ ] **Step 4: Run** `ww test backend workflows`. Expected: all pass.
- [ ] **Step 5: Commit:** `feat(workflows): check links that hide their target`

### Task 3: Content (`base.content`)

**Files:** Modify `WF/checks.py`, `WF/facts.py`, `WF/starter/mail.json`. Test `WF/tests/test_content.py`.

**Interfaces:**
- Consumes: `bodies()`, `common.visible_text.content_flags(html_parts, plain_parts)`, `html_to_visible`.
- Produces: check `base.content`, label "Content", required. Outputs `form: bool`, `script: bool`, `hidden_text: bool`, `image_only: bool`, `points: int`.

Facts, group `content`: `password_form` 12, else `form` 6; `active_content` 6 (`script`, `iframe`, `object`, `embed`); `data_link` 10 (an `href` or form `action` starting `data:` or `javascript:`); `ai_directed_text` 10; `unicode_tags` 6; `invisible_characters` 3; `hidden_text` 2; `plain_html_differ` 3; `image_only` 4 (at least one image and at most 5 visible words).

- [ ] **Step 1: Write failing tests:** one per fact; a plain-text mail gives `done` and nothing; a normal newsletter with a preheader stays under 6; no excerpt of hidden or visible text in any result; a huge and a deeply nested HTML part finish within a time bound.
- [ ] **Step 2: Run** `ww test backend workflows.tests.test_content`. Expected: fails.
- [ ] **Step 3: Implement** with one `html.parser` pass for the tags.
- [ ] **Step 4: Run** `ww test backend workflows`. Expected: all pass.
- [ ] **Step 5: Commit:** `feat(workflows): check what a mail's content does`

### Task 4: Wording (`base.wording`)

**Files:** Create `WF/wording.py` (patterns). Modify `WF/checks.py`, `WF/facts.py`, `WF/starter/mail.json`. Test `WF/tests/test_wording.py`.

**Interfaces:**
- Consumes: `bodies()`, `html_to_visible`, `strip_invisible`.
- Produces: check `base.wording`, label "Wording", required. Outputs `payment: bool`, `credentials: bool`, `urgency: bool`, `points: int`. `wording.categories(text: str) -> set[str]`.

Facts, group `wording`: `asks_payment` 3 (payment, transfer, invoice to pay, gift cards, IBAN and their French forms), `asks_credentials` 3 (password, sign in or verify your account), `urgent` 2 (urgent, immediately, within 24 hours, account will be closed). Subject and visible text, NFKC, invisible characters removed.

- [ ] **Step 1: Write failing tests:** each category in English and French; an IBAN; hidden text alone does not count; an ordinary meeting mail gives nothing; all three give 6; 100,000 characters of near-matches finish within a time bound.
- [ ] **Step 2: Run** `ww test backend workflows.tests.test_wording`. Expected: fails.
- [ ] **Step 3: Implement** with fixed patterns, no nested repetition.
- [ ] **Step 4: Run** `ww test backend workflows`. Expected: all pass.
- [ ] **Step 5: Commit:** `feat(workflows): check what a mail asks for`

### Task 5: Sender seen before, docs and measurement

**Files:** Modify `WF/checks.py`, `WF/starter/mail.json`, `WF/README.md`. Test `WF/tests/test_seen_before.py`.

**Interfaces:**
- Produces: check `base.seen_before`, label "Sender in earlier reported mails", not required. Output `earlier_cases: int`. No facts. A mail file: `skipped`.

Count earlier cases whose mail has the same sender address (lower case, from `Mail.mail_from`; confirm its format first). Exclude the case itself.

- [ ] **Step 1: Write failing tests:** 0, 2 earlier cases, the case itself not counted, another sender not counted, a mail file skipped, verdict unchanged by this check.
- [ ] **Step 2: Run** `ww test backend workflows.tests.test_seen_before`. Expected: fails.
- [ ] **Step 3: Implement**, list every step of the starter in `WF/README.md`.
- [ ] **Step 4: Run** the whole backend suite (`ww test backend`). Expected: all pass, apart from the known `test_campaign_task` flake.
- [ ] **Step 5: Measure** with `workflow_compare` on the lab sets and past cases, before and after this plan, counts only and per set. Report for each new fact how often it fires on normal and on unwanted mail. Say what the sets cannot show: no recent business HTML mail.
- [ ] **Step 6: Commit:** `feat(workflows): note a sender seen in earlier mails`

---

## Reusing IOC results (short design, not yet approved)

**Problem.** A value seen again in a new case is analyzed again. Only Cortex's own cache (10 minutes) avoids it. The URL planner's reuse across cases never fires: it looks for URLs marked `analyzed`, and nothing marks them so.

**Design.** One rule where an engine job is started (`connectors.engines._start`), so it covers every engine:

- Before starting, look for a `Success` report of the same analyzer on the same URL, domain, IP or hash, younger than that type's window.
- If there is one, add the case's `CaseAnalyzerJob` row pointing at it, already finished. Nothing is started. The ledger already lets cases share a job.
- A re-analysis (`force=True`) always runs.
- Failed, unfinished and older reports are never reused. Age counts from when the report was made, so reuse never extends it.
- Allow and deny lists and scoring apply to a reused report as to a new one.
- Files and mail contents are left out.

**Settings.** `analysis.reuse_hours` per type, **off by default** (0). Suggested when switched on: URL, domain and IP 24, hash 168.

**URL planner.** Its own cross-case step is removed; merging duplicates within a mail and the per-domain limit stay.

**What it costs.** A site that turns bad inside the window is missed until the window ends or someone re-runs the analysis. The analyst sees the report's date, not a "reused" label. Two cases arriving together still both run.

**Not chosen.** A cache in front of each engine (several places to get wrong); reusing across the whole ledger with no age limit (stale verdicts).

### Task 6: Reuse recent IOC results (only once the design above is approved)

**Files:** Modify `BE/connectors/engines.py`, `BE/url_process/url_utils/url_planner.py`, `CONFIG.md`, `docs/architecture.md`, `docs/components/backend/observable-processors.md`, `CHANGELOG.md`. Test `BE/connectors/tests/test_engine_reuse.py`.

**Interfaces:**
- Consumes: `get_config("analysis.reuse_hours")` as `{type: hours}`; anything else, or a value that is not a positive whole number, means off.
- Produces: in `_start`, the reused ledger job id is returned like a started one.

- [ ] **Step 1: Write failing tests:** off by default starts the job; a fresh success is reused and the engine is not called; the case finalises with the same verdict as with a new run; an old, failed or in-progress report is not reused; `force` runs; another analyzer or value is not reused; a file is never reused; the same case dispatching twice keeps one row.
- [ ] **Step 2: Run** `ww test backend connectors.tests.test_engine_reuse`. Expected: fails.
- [ ] **Step 3: Implement**, and delete `_find_reusable_prior` and its step.
- [ ] **Step 4: Run** `ww test backend connectors url_process cortex_job score_process`. Expected: all pass.
- [ ] **Step 5: Commit:** `feat(connectors): reuse recent IOC results`
