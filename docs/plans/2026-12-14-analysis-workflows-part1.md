# Analysis workflows, part 1: engine, base checks and compare mode

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** After today's analysis finishes a mail case, run a checklist workflow that needs no AI and no outside service, and show its verdict and reasons next to today's without changing anything else.

**Architecture:** New Django app `workflows`. Pure modules hold the graph, the facts and the scoring; a loader turns a case or a mail file into one `Material`; a runner walks the graph and one Celery task stores the result. Engine results are read from the reports the case already has.

**Tech Stack:** Django, Celery, DRF; React 19, MUI, TanStack Query. No new dependency.

**Spec:** `docs/specs/2026-12-14-analysis-workflows-design.md`

Paths: `BE` = `Suspicious/Suspicious`, `FE` = `suspicious-ui/src`, `WF` = `BE/workflows`.

## Global Constraints

- No real mail, dataset, or text from one enters git: test mails are built in the test with `EmailMessage`, with `.example` domains. phishing_pot is CC BY-NC 4.0: lab measurement only, never used to choose a shipped value.
- `workflows.mode.mail` is `off` (default) or `compare`. Any other value, `decide` included, means `off` and logs a warning.
- In `compare` nothing outside the `workflows_*` tables is written, no analyzer job starts, no event is emitted, no external call is made.
- A mail only becomes Safe through the existing trusted-sender rule; a clean-looking mail from an unproven sender is Inconclusive.
- Thresholds: 15 points or more Dangerous, 6 to 14 Suspicious. Score bands: Safe 0 to 4, Suspicious 5 to 7, Dangerous 8 to 10, Inconclusive 5.
- Links and domains: 20 items per check, worst first, the number left out is recorded.
- At most 60 blocks per workflow. Stored item labels at most 300 characters; no mail body, header block or attachment content in any step.
- Mail text, names and links are attacker-written: data only, never code, shown as plain text.
- Conventional Commits, subject at most 72 characters, no trailers or footers. No push.
- Tests: `ww test backend <module>` and `ww test frontend <path>` from the worktree root; then `rm -f Suspicious/Suspicious/gunicorn.conf.py`.

## Review Focus

- The stored message is missing, over the size limit, or the object store is down: the base checks say `failed`, the verdict is Inconclusive with "the mail could not be read", never Safe. (Task 3, Task 4)
- A long newsletter with 300 links: 20 are checked, only the worst counts, the run finishes in seconds. (Task 3)
- A broken mail (no From, two From headers, an unknown charset, a truncated MIME part): one check fails, the others still answer. (Task 3)
- A case analysed again: a second run appears, and the case page shows the newest. (Task 5, Task 7)
- A worker killed half-way, or a case deleted before the task starts: one finished run or none, never two or a crash. (Task 5)

---

### Task 1: Keep mail out of the repository

**Files:**
- Create: `scripts/ci/check-no-mail.sh`, `scripts/ci/tests/test_check_no_mail.sh` (follow the layout already in `scripts/ci/tests`)
- Modify: `.gitignore`, `.github/workflows/ci.yml` (job `backend-lint`, next to `check-chromadb-version.sh`)

**Interfaces:**
- Produces: `bash scripts/ci/check-no-mail.sh`, exit 1 and the file names when a tracked mail or dataset file is not on its allow-list.

- [ ] **Step 1: Write the failing test:** in a temporary git repository, `demo.eml` tracked at an allowed path passes; `corpora/x.eml`, `a.mbox`, `b.msg`, `c.7z` and `Analyzers/AIMailAnalyzer/mailbox_dataset.csv` each make it exit 1 and print the path.
- [ ] **Step 2: Run it.** Expected: fails, no script.
- [ ] **Step 3: Implement.** Match `git ls-files` against `\.(eml|msg|mbox|7z)$`, `(^|/)corpora/` and `dataset[^/]*\.csv$`. Allowed: `Suspicious/Suspicious/case_handler/demo_mails/0[1-6]-*.eml` and `email-feeder/tests/fixtures/sample.msg`. Add to `.gitignore`: `corpora/`, `*.mbox`, `*.eml`, `*.msg` (the seven tracked files stay tracked).
- [ ] **Step 4: Run the test and the script on the repository.** Expected: both exit 0.
- [ ] **Step 5: Commit:** `ci: refuse tracked mails and datasets`

---

### Task 2: Graph, facts and scoring (pure)

**Files:**
- Create: `WF/__init__.py`, `WF/apps.py`, `WF/graph.py`, `WF/facts.py`, `WF/scoring.py`, `WF/tests/__init__.py`, `WF/tests/test_graph.py`, `WF/tests/test_facts.py`, `WF/tests/test_scoring.py`
- Modify: `BE/suspicious/settings.py` (`INSTALLED_APPS`, `APP_LOGGERS`)

**Interfaces:**

```python
# graph.py. Definition (JSON):
# {"subject": "mail",
#  "blocks": {"start": {"type": "start"}, "headers": {"type": "check", "check": "base.headers", "required": true},
#             "listed": {"type": "decision", "branches": [{"way": "yes", "join": "all",
#                 "conditions": [{"block": "lists", "output": "deny_listed", "op": "is", "value": true}]}]},
#             "end": {"type": "end"}},
#  "links": [{"from": "start", "way": "next", "to": "headers"}, ...]}
@dataclass(frozen=True)
class Problem: block: str; message: str
def validate(definition: dict, outputs: dict[str, dict[str, str]]) -> list[Problem]   # outputs: check key -> {output name: "bool"|"int"|"str"}
def ready(definition: dict, taken: dict[str, str]) -> list[str]      # taken: finished block id -> way out; blocks that can run now
def unreached(definition: dict, taken: dict[str, str]) -> set[str]   # blocks whose every incoming link was not taken
def decide(block: dict, results: dict[str, list[dict]]) -> str       # way out; results: block id -> outputs, one dict per item

# facts.py
@dataclass(frozen=True)
class Fact: key: str; group: str; points: int; note: str
GROUP_CAPS: dict[str, int]; DEFAULT_CAP = 6
def total(facts: list[Fact]) -> int
def from_signals(signals: dict) -> list[Fact]             # mail_signals.signals.collect_signals
def from_findings(findings: list) -> dict[str, list[Fact]]  # attachment_checks Finding, by file name
def from_lookalike(found, host: str) -> list[Fact]        # domain_intel.names.Lookalike or None

# scoring.py
@dataclass(frozen=True)
class RunInput:
    deny_reason: str; sender_proven: bool
    message_facts: list[Fact]
    item_facts: dict[tuple[str, str], list[Fact]]            # (type, label); type link, domain or attachment
    item_sources: dict[tuple[str, str], list[SourceVerdict]]
    unsatisfied: list[str]                                   # labels of required checks that failed or were skipped
    planned: int; answered: int
@dataclass(frozen=True)
class RunVerdict: level: str; score: float; confidence: int; points: int; rule: str; reason: str
def score_run(data: RunInput) -> RunVerdict
```

Graph rules: a block is ready when every incoming link comes from a block that is finished or unreached and at least one was taken; a way out with no link goes to `end`; `end` is ready only when nothing else can run. Operators `is`, `is_not`, `at_least`, `at_most`, `contains`; `over` is `any` (default), `all` or `count` (then compared as a number). A missing output makes a condition false. `validate` reports: no or several `start`/`end`, unknown type or check, a loop, an unreachable block, a condition on a block that is not earlier or an output it does not declare, an unknown operator or way, over 60 blocks.

Starting points. The checks in `url_evidence` and `mail_consistency` keep theirs (copy both `GROUP_CAPS`; `nested` is 12). New ones:

| Group (cap) | Fact: points |
|---|---|
| `auth` (6) | DMARC fail stamped by a trusted server: 6; SPF or DKIM fail by a trusted server: 3; any of them when no trusted server is configured: 2; stamped by an untrusted server: none |
| `header` (8) | more than one From: 6; no Message-ID: 3; reply subject without thread headers: 3; Reply-To on another domain: 2; Date over a day away: 2; Received out of order: 1 |
| `text` (8) | mixed alphabets in the subject or name: 6; invisible characters there: 5 |
| `lookalike` (12) | look-alike characters 12, close spelling 10, contains the company name 6, other extension 3 |
| `attachment_file` (15) | double extension 15; right-to-left name, executable, macro in a macro-free name 12; type mismatch, program in an archive, PDF launch, padded name 10; invisible name 6; encrypted archive 4; Office macros 3; active PDF, carrier file 2; any other kind 0 |

A type mismatch of level `info` is 0.

Scoring, first match wins; points = `total(message_facts)` plus, for each item type, the highest `total` of its items:

| Rule | Condition | Result |
|---|---|---|
| `deny-listed` | `deny_reason` | Dangerous, 10, confidence 100 |
| `item-dangerous` | `score_observable` says Dangerous for an item | Dangerous |
| `points-dangerous` | points ≥ 15 | Dangerous |
| `item-suspicious` | an item is Suspicious and points < 6 | Suspicious |
| `points-suspicious` | points ≥ 6 | Suspicious |
| `sender-proven` | `sender_proven` and no `unsatisfied` | Safe |
| `not-checked` | `unsatisfied` | Inconclusive, reason names them |
| `nothing-found` | otherwise | Inconclusive, "Nothing suspicious found, sender not proven." |

Score: Dangerous `min(10, 8 + max(0, points - 15) // 5)`, Suspicious `min(7, 5 + max(0, points - 6) // 3)`, Safe `min(4, points)`, Inconclusive 5. Confidence: `round(100 * answered / planned)`, 0 when nothing was planned.

- [ ] **Step 1: Write the failing tests.** Table tests with, at least:

```python
def test_a_join_waits_for_both_and_ignores_a_branch_not_taken(self): ...   # a->c, b->c; b unreached => c ready after a
def test_an_unlinked_way_goes_to_end(self): ...
def test_validate_names_the_block(self):   # loop, unreachable, later block in a condition, undeclared output, 61 blocks: one Problem each, right block id

def test_related_facts_count_once(self):
    self.assertEqual(total([Fact("a", "text", 6, ""), Fact("b", "text", 5, "")]), 8)
def test_a_header_stamped_by_an_untrusted_server_gives_no_points(self): ...

def test_three_hundred_links_count_as_the_worst_one(self):
    items = {("link", f"https://l{i}.example"): [Fact("ip_host", "host", 5, "")] for i in range(300)}
    self.assertEqual(score_run(run(item_facts=items)).level, "Inconclusive")       # 5 points, not 1500
def test_two_strong_sources_must_agree_on_the_same_item(self): ...                # same link Dangerous, two links Suspicious
def test_thresholds(self):  # 5 Inconclusive, 6 Suspicious/5, 14 Suspicious/7, 15 Dangerous/8, 25 Dangerous/10
def test_safe_needs_a_proven_sender_and_every_required_check(self): ...
def test_an_unproven_clean_mail_is_inconclusive(self):
    v = score_run(run()); self.assertEqual((v.level, v.rule, v.score), ("Inconclusive", "nothing-found", 5))
```

- [ ] **Step 2: Run** `ww test backend workflows`. Expected: import errors.
- [ ] **Step 3: Implement** the three modules. No Django import in `graph.py` and `facts.py`; `scoring.py` imports only `score_observable` and `SourceVerdict`. `score_observable` reads a setting through `_young_domain_discount_on`, so its tests use Django's `TestCase`.
- [ ] **Step 4: Run** the same command. Expected: all pass.
- [ ] **Step 5: Commit:** `feat(workflows): graph, facts and scoring rules`

---

### Task 3: Reading a mail, and the base checks

**Files:**
- Create: `WF/material.py`, `WF/checks.py`, `WF/tests/mails.py` (builders), `WF/tests/test_material.py`, `WF/tests/test_checks.py`

**Interfaces:**
- Consumes: Task 2.

```python
# material.py
@dataclass(frozen=True)
class Item: type: str; label: str; obj: object | None = None    # type link | domain | address | ip | hash | file; obj: the stored observable
@dataclass
class Material:
    msg: EmailMessage | None; error: str          # msg None => error says why ("not stored or too large", "store unavailable")
    items: list[Item]; left_out: dict[str, int]   # after the cap of 20 links and 20 domains
    deny_reason: str; sender_proven: bool
    case: Case | None
def from_case(case) -> Material
def from_bytes(raw: bytes) -> Material

# checks.py
DONE, NOTHING, NO_DATA, FAILED, SKIPPED = "done", "nothing", "no_data", "failed", "skipped"   # NOTHING: nothing of that type to check
@dataclass
class CheckResult:
    status: str; item: Item | None = None; outputs: dict = field(default_factory=dict)
    facts: list[Fact] = field(default_factory=list); sources: list[SourceVerdict] = field(default_factory=list); detail: str = ""
@dataclass(frozen=True)
class Check: key: str; label: str; layer: str; outputs: dict[str, str]; run: Callable[[Material], list[CheckResult]]
CHECKS: dict[str, Check]
def way_out(results: list[CheckResult]) -> str   # done | no_data | failed
```

| Key | Label | Built on | Outputs |
|---|---|---|---|
| `base.lists` | Allow and deny lists | `Material.deny_reason`, `sender_proven` | `deny_listed` bool, `sender_proven` bool |
| `base.headers` | Headers | `collect_signals(msg, get_config("scoring.trusted_authserv_ids"))` | `points` int, `auth_failed` bool |
| `base.conversation` | Sender and conversation | `mail_consistency.checks.evaluate` | `points` int |
| `base.links` | Links | `url_evidence.facts.evaluate` and `find_lookalike`, per link | `points` int |
| `base.domains` | Sender and other domains | `find_lookalike`; sender domain is a message fact, others are items | `points` int, `lookalike` bool |
| `base.attachments` | Attachments | `attachment_checks.checks.analyse_message` | `points` int, `executable` bool |
| `connector.reputation` | Reputation sources | stored reports, per item | `worst` str (a `score_observable` band), `sources` int |

Decisions:
- `from_case`: message through `attachment_checks.source.read_eml`; items from `collect_case_targets`; `deny_reason` from `collect._compute_deny_listed`; `sender_proven` from `trusted_sender.ai_may_be_overruled`. Errors are caught here and become `error`.
- `from_bytes`: links from `mail_consistency.checks._hrefs` and `_URL` over the text parts; `deny_reason` with `_is_address_deny_listed` on each host; `sender_proven` is `authenticated_company_sender(...)` and every item `_listed` and no attachment.
- Link order: points of `url_evidence` first, over the first 200 links, then the first 20 are kept. A domain that is the host of a kept link is not checked again. The company's own and allow-listed hosts (`domain_intel._skipped`) give no facts but count as checked.
- `base.conversation` passes a directory only for a case with `mail_consistency` enabled (`build_directory` with its config); otherwise `directory=None`, no LDAP call.
- `connector.reputation`: reports through `observable_collect._bucket_reports` (it already takes any field), newest per analyzer, `source_verdict_from_report`; leave out the analyzers of the base checks and the AI analyzer (`ai_analyzer_name()`). `FAILED` when every source of an item failed. With no `case`, `SKIPPED`, "no stored reports for a mail file".
- A check that raises is `FAILED` with the exception's class name only. `msg is None` makes every message check `FAILED` with `Material.error`.

- [ ] **Step 1: Write the failing tests** with mails from `tests/mails.py`: `plain()`, `executable_attachment()`, `lookalike_sender()`, `forged_thread()`, `newsletter(links=300)`, `no_from()`, `two_from()`, `bad_charset()`, `truncated_mime()`.

```python
def test_a_mail_that_cannot_be_read_fails_every_message_check(self):   # store raises; store has none; over the limit
def test_found_nothing_is_done_not_no_data(self):                      # plain(): headers and conversation DONE, attachments NOTHING
def test_a_newsletter_is_capped_and_says_so(self):                     # 20 links, left_out["link"] == 280, under 5 s
def test_each_broken_mail_still_gets_answers(self):                    # for the 4 broken mails: no exception; at least one check DONE
def test_the_same_mail_gives_the_same_facts_from_a_case_and_a_file(self): ...
def test_a_forged_company_sender_with_no_link_is_not_proven(self): ... # trusted_authserv_ids unset, and set with an untrusted stamp
def test_reputation_reads_reports_and_starts_nothing(self):            # patch connectors.engines.dispatch and requests.Session.send to fail
```

- [ ] **Step 2: Run** `ww test backend workflows`. Expected: the new tests fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `ww test backend workflows connectors score_process`. Expected: all pass.
- [ ] **Step 5: Commit:** `feat(workflows): base checks on a case or a mail file`

---

### Task 4: Runner, tables and the starter workflow

**Files:**
- Create: `WF/runner.py`, `WF/models.py`, `WF/migrations/0001_initial.py`, `WF/starter/mail.json`, `WF/starter/__init__.py`, `WF/admin.py` (read-only), `WF/tests/test_runner.py`, `WF/tests/test_starter.py`

**Interfaces:**
- Consumes: Tasks 2 and 3.

```python
# runner.py
@dataclass
class StepRecord: block: str; label: str; layer: str; way: str; results: list[CheckResult]; duration_ms: int
@dataclass
class RunRecord: steps: list[StepRecord]; verdict: RunVerdict; left_out: dict[str, int]
def execute(definition: dict, material: Material, *, layers=("base", "connector"), budget_s: float = 240) -> RunRecord   # no database write

# models.py
class Workflow: name (100, unique), subject (10: mail|ioc|file), current FK WorkflowVersion null SET_NULL
class WorkflowVersion: workflow FK, number, definition JSON, digest (64), published_by FK user null SET_NULL, published_at, note; unique (workflow, number)
class WorkflowRun: case FK CASCADE, version FK PROTECT, mode, state (pending|running|done|failed), attempts, created_at, started_at, finished_at,
    level, score, confidence, points, rule, reason (500), left_out JSON, current_result (20)   # today's verdict when the run finished
class WorkflowStep: run FK CASCADE, position, block, label, layer, item_type, item (300), status, way, outputs JSON, facts JSON, sources JSON, detail (300), duration_ms

# starter/__init__.py
def current_version(subject: str) -> WorkflowVersion   # publishes starter/<subject>.json as a new version when its digest changed
```

- A layer not in `layers`, or `connector.reputation` without reports, is `SKIPPED` and follows `no_data`.
- After `budget_s`, the remaining checks are recorded `FAILED`, "ran out of time", and the run goes to End.
- The deny list and the sender proof are read from `Material` at End, whether or not the graph has `base.lists`.
- `planned` is every check the route reached; `answered` those with `DONE` or `NOTHING`. A required check the route did not reach is not unsatisfied; one that is `FAILED` or `SKIPPED` is.
- Starter mail workflow: start → `lists` → decision `deny_listed`: yes → End; otherwise → headers, conversation, links, domains, attachments in parallel → reputation → End. The six `base.*` checks are required; reputation is not.

- [ ] **Step 1: Write the failing tests.**

```python
def test_the_starter_workflow_is_valid(self): self.assertEqual(validate(load("mail"), declared_outputs()), [])
def test_a_deny_listed_mail_stops_early_and_is_dangerous(self): ...          # steps == lists, decision, end
def test_a_deny_listed_mail_is_dangerous_without_the_lists_block(self): ...
def test_an_unreadable_mail_is_inconclusive_and_says_why(self): ...          # rule "not-checked", never Safe, even with sender_proven
def test_a_failing_check_does_not_stop_the_run(self): ...
def test_the_base_alone_reaches_a_verdict(self):                             # layers=("base",): executable_attachment() -> Dangerous
def test_out_of_time_ends_the_run(self): ...                                 # budget_s=0
def test_same_starter_file_same_version_changed_file_next_number(self): ...
def test_hostile_text_changes_no_route(self):                                # subject and names holding JSON, "deny_listed: true", {{ }}: same steps as plain()
```

- [ ] **Step 2: Run** `ww test backend workflows`. Expected: the new tests fail.
- [ ] **Step 3: Implement**, then `makemigrations workflows` in the test container; only `0001_initial.py` is new.
- [ ] **Step 4: Run** the tests and `makemigrations --check --dry-run`. Expected: pass, no changes detected.
- [ ] **Step 5: Commit:** `feat(workflows): runner, tables and the starter mail workflow`

---

### Task 5: Compare mode

**Files:**
- Create: `WF/compare.py`, `WF/tasks.py`, `WF/tests/test_compare.py`
- Modify: `BE/cortex_job/cortex_utils/reconciliation.py` (after `emit_connector_event("case_finalised", case)`), `BE/suspicious/settings.py` (beat entry `sweep-workflow-runs`, 300 s)

**Interfaces:**
- Consumes: `execute`, `from_case`, `current_version`.
- Produces: `compare.mode(subject) -> str`; `compare.start_safely(case) -> None` (mail cases only, by `score_process.replay.road_of`; never raises; creates the run and queues the task on commit); tasks `run_workflow(run_id)` and `sweep_runs()`.

- `run_workflow` claims with a conditional update: `pending`, or `running` started over 10 minutes ago; it raises `attempts`. `acks_late`, `reject_on_worker_lost`, `soft_time_limit=300`, `time_limit=330`. Steps and the result are written in one transaction that first deletes the run's earlier steps.
- `sweep_runs` queues again the runs that are `pending` for 10 minutes or `running` for over 10, and marks `failed` those with 3 attempts.
- Switched to `off` while runs wait: they are marked `failed`, reason "compare mode was switched off".

- [ ] **Step 1: Write the failing tests.**

```python
def test_off_by_default_and_decide_is_refused(self): ...                     # no run; a warning for "decide"
def test_finalising_a_mail_case_leaves_one_finished_run(self): ...           # through reconcile_case_core, as case_handler/tests/test_recheck.py WiringTests does
def test_compare_changes_nothing_else(self):
    # snapshot case row, CaseVerdict, CaseAnalyzerJob, AnalyzerReport, ConnectorDelivery, observables' ioc_* and mail.outbox before and after: equal
def test_a_failure_to_start_does_not_break_finalisation(self): ...           # current_version raises: the case is FINALIZED, the event emitted
def test_a_redelivered_task_changes_nothing(self): ...                       # second call on a done run: same steps, same finished_at
def test_a_dead_worker_is_picked_up_and_gives_up_after_three(self): ...
def test_a_case_deleted_before_the_task_runs(self): ...                      # no exception
def test_a_second_analysis_makes_a_second_run(self): ...
def test_file_and_ioc_cases_get_no_run(self): ...
```

- [ ] **Step 2: Run** `ww test backend workflows`. Expected: the new tests fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `ww test backend workflows cortex_job case_handler`. Expected: all pass.
- [ ] **Step 5: Commit:** `feat(workflows): run beside today's analysis in compare mode`

---

### Task 6: `workflow_compare`

**Files:**
- Create: `WF/measure.py`, `WF/management/__init__.py`, `WF/management/commands/__init__.py`, `WF/management/commands/workflow_compare.py`, `WF/tests/test_measure.py`

**Interfaces:**
- `manage.py workflow_compare --cases [--limit N]`: past mail cases with an analyst verdict (`replay.analyst_labels()`), run in memory, beside today's own verdict.
- `manage.py workflow_compare --mails DIR --label Safe|Unwanted|Dangerous [--mails DIR --label ...]`: files run as `from_bytes`.
- `--layers base` (default `base,connector`), `--json FILE`.
- `measure.summarise(rows: list[Row]) -> dict`, `Row(set_name, label, level, rule, checks_fired, today=None, error=None)`.

Output, per set and never mixed: mails read and failed; label by level table; dangerous called Safe, safe called Dangerous and share of Inconclusive with `replay.wilson` intervals; deciding rules; for each fact, in how many mails of each label it fired. For cases, the same for today's verdict: the latest `CaseVerdict` whose reason is `initial`, `recheck` or `recovery`, since `case.results` may hold the analyst's. A case without one is counted and left out of that comparison.

It prints counts only: no subject, address, link, file name or path below the given directory. It writes nothing to the database.

- [ ] **Step 1: Write the failing tests:** `summarise` on a hand-made list with known counts; two sets stay apart; a folder with one good mail, one empty file and one binary file gives 1 read, 2 failed; the output holds none of the mail's subject, sender, link or file name; `WorkflowRun` stays empty; a case whose verdict an analyst changed is compared on the earlier one.
- [ ] **Step 2: Run** `ww test backend workflows.tests.test_measure`. Expected: fails.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the same command. Expected: all pass.
- [ ] **Step 5: Commit:** `feat(workflows): measure a workflow on labelled mails`

---

### Task 7: "Workflow comparison" on the case page

**Files:**
- Create: `BE/api/views/workflow_run.py`, `BE/api/tests/test_workflow_run.py`, `FE/features/investigation/components/WorkflowRunSection.tsx`, `FE/features/investigation/components/__tests__/WorkflowRunSection.test.tsx`
- Modify: `BE/api/urls.py`, `FE/features/investigation/api.ts`, `FE/features/investigation/components/InvestigationOverview.tsx` (after "Why this verdict")

**Interfaces:**
- `GET /api/investigations/<int:case_id>/workflow-run/` → `{"run": null}` or `{"run": {"workflow", "version", "finished_at", "duration_ms", "today", "level", "score", "confidence", "points", "rule", "reason", "left_out", "steps": [{"label", "layer", "status", "way", "points", "items": [{"item", "status", "facts": [{"points", "note"}], "sources": [{"name", "verdict"}], "detail"}]}]}}`. The newest `done` run. Access exactly as `api/views/case_assistant.py`: `InvestigationAccessMixin`, `IsInvestigator`, `has_elevated_view`, else 404.
- `getWorkflowRun(caseId: number): Promise<WorkflowRun | null>`; `<WorkflowRunSection caseId={number} />`.

```
Workflow comparison                    Mail, version 1 · 2 s
Today: Suspicious     Workflow: Dangerous, 16 points
The workflow does not change this case.

 Allow and deny lists   Nothing found
 Headers                +6   DMARC failed according to mx.meridian.example
 Links (2)              +10  the name meridian appears on a host that is not ours
 Attachments            Nothing to check
 Reputation sources     Skipped: no stored reports
 Decided by: 15 points or more
```

Nothing is shown when `run` is null or the request fails with 404. Status is text, never colour alone. Facts and items are plain text: no link, no Markdown. Items left out by the cap read "280 more links not checked". Steps are a list with one entry per check; a check with several items shows the worst, and the rest in a native `<details>`.

- [ ] **Step 1: Write the failing tests.** API: CERT and Admin 200, reporter 404, a CISO on their own submission 404, no run gives `null`, two runs give the newest, a constant number of queries for 1 and 20 items. UI: shows both levels and the sentence "The workflow does not change this case."; renders nothing for `null`; an item `<img src=x onerror=alert(1)>` is text; skipped and failed are told apart; the "not checked" count.
- [ ] **Step 2: Run** `ww test backend api.tests.test_workflow_run` and `ww test frontend src/features/investigation`. Expected: the new tests fail.
- [ ] **Step 3: Implement.** Regenerate the API schema if the repository checks it in.
- [ ] **Step 4: Run** both again, then `pnpm lint` and `pnpm build`. Expected: all pass.
- [ ] **Step 5: Commit:** `feat(investigation): show the workflow beside today's verdict`

---

### Task 8: Documentation, full suite and first measurement

**Files:**
- Create: `docs/components/backend/workflows.md`, `BE/workflows/README.md` (short, links to it)
- Modify: `mkdocs.yml`, `CHANGELOG.md` (`[Unreleased]`: Upgrading, Added), `CONFIG.md`, `CLAUDE.md` (apps table, one row)

- [ ] **Step 1: Write the page:** what compare mode does and does not do; the checks and their points; the scoring table; switching on with `workflows.mode.mail = compare`; reading the case section; measuring; that no mail is Safe while `scoring.trusted_authserv_ids` is empty.
- [ ] **Step 2: Run the full backend and frontend suites.** Expected: green apart from the known order-dependent failures in `connectors.contrib.ai_model.tests.test_campaign_task`, which also occur on main.
- [ ] **Step 3: Measure locally**, base layer only, in a test container with the folders mounted read-only and no network: phishing_pot as Dangerous, the untroubled.org 2025 sample as Unwanted, the kernel list sample as Safe. Write the counts to `docs/plans/2026-12-14-tests-and-backlog.md` with the date, the set sizes and the warning that the sets differ in how they were collected. Change no point or threshold because of phishing_pot.
- [ ] **Step 4: Run** `bash scripts/ci/check-no-mail.sh` and `git status --short`. Expected: exit 0; no mail or dataset file.
- [ ] **Step 5: Commit:** `docs(workflows): compare mode, checks and first numbers`

Enabling `compare` on the dev stack needs a rebuild and is asked for separately.
