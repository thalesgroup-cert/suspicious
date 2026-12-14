# Analysis workflows: design (approved 2026-12-14)

## Intent

CERT decides how a case is analysed. They link blocks on a page into a workflow: what to check, in what order, what to
do next depending on the answer. The workflow without AI and without external services is the **base** of Suspicious and
reaches a verdict by itself. AI and connectors are optional layers that improve it.

Why: today every analyzer enabled for a data type starts at once, nothing can depend on an earlier answer, and the
analysis hangs on Cortex's launch, poll and report cycle. A mail without the AI classifier mostly ends as Inconclusive
(`ai_missing` in `score_case`): on the dev stack the classifier decided 218 of 294 mail cases.

## Goals

- A verdict on a mail with no AI and no external service, with the reasons written down.
- Connector blocks that query public or private endpoints directly. Cortex analyzers stay available as blocks.
- With AI on: narrow typed questions guide the run, each recorded with its probability; a larger model writes the summary.
- Every case shows which steps ran, what each answered, which way the run went and how the score was reached.
- A no-code page for users with CERT rights.

## Non-goals

- A general automation tool: no loops, no scripts typed into a block, no response actions (blocking, deleting mail).
- A model that chooses its own steps or sets the verdict.
- Replacing today's analysis before the comparison below says so.
- Campaign detection without AI. It uses the classifier's vectors today and stays in the AI layer.

## Approaches

| | Trade-off |
|---|---|
| **A. Our own small engine on Celery (picked)** | Fits our permissions, cases and reports; we maintain it |
| B. Windmill underneath | Editor ready-made; another service holding mail, the core verdict outside Suspicious, parts are paid |
| C. An ordered checklist with "if" rules, no canvas | Quickest; hard to follow once flows branch, and not the page wanted |

Ideas borrowed, no code copied: step, branch and result layout from Windmill OpenFlow; step types from OASIS CACAO 2.0;
source reliability from XSOAR's DBotScore; typed questions, probabilities and three answer bands from TypeSafe's Jev.

## The three layers

| Layer | Blocks | If it is off |
|---|---|---|
| Base | allow and deny lists, trusted sender, header signals, conversation and sender checks, link facts, look-alike domains, attachment checks | cannot be off: it needs no service. Lists and sender proof are always read at End, even if the graph has no block for them |
| AI | mail classifier, questions, final summary | its blocks are skipped |
| Connectors | VirusTotal, Watcher, MISP lookup, custom endpoints, each Cortex analyzer | its blocks are skipped |

A skipped block never stops a run. The record says what was not checked and why.

The base reuses code that exists: `mail_signals`, `mail_consistency`, `url_evidence`, `domain_intel` (its look-alike check;
the RDAP age lookup is external, so it belongs to the connector layer), `attachment_checks`, `trusted_sender`, and the
lists in `settings`. They become always available as blocks, whether or not their connector is enabled today. Two things must be
added: their engines return nothing both for "found nothing" and for "could not read the mail", so the blocks call the inner
functions and tell the two apart; and only `url_evidence` and `mail_consistency` give points today, so headers, attachments and
look-alikes get starting points in part 1. The functions take the raw message, not a case id, so they also run on a mail file.

## Workflow

A workflow belongs to a subject, `mail`, `ioc` or `file` (the three roads of `score_process.replay.road_of`), and is a graph
without loops. One published workflow per subject is
**current**. Each publication is an immutable numbered version; a run keeps the version it used; going back means
publishing an older version again. Suspicious ships a read-only starter workflow per subject, to copy.

### Blocks

| Block | Does | Ways out |
|---|---|---|
| Start | the case | one |
| Check | runs one check on the mail, or on each observable of its type | `done`, `no data`, `failed` |
| Decision | ordered conditions on earlier results, first match wins | one per condition, plus `otherwise` |
| Question (AI) | asks one typed question | one per answer, plus `unsure` |
| Ask the analyst | puts a question on the case | none, see below |
| End | scores the run | none |

A way out that is not linked leads to End, so a run always finishes.

`done` means the check ran, also when it found nothing wrong. `no data` means the service knows nothing about the item, or the
mail has no item of that type. `failed` means it could not be checked. A **skipped** block (its layer or connector is off)
follows `no data`, or `unsure` for a question, and is recorded as skipped.

A Check can be marked **required**: the case cannot be Safe unless it was done or had nothing to check. Failed and skipped
both block Safe. The starter workflows mark the base checks.

- **Parallel by default.** A block runs when every block linked into it has finished or was not taken, and at least one was
  taken. Blocks that do not depend on each other run at the same time.
- **Several observables.** A Check on links runs once per link, up to 20 (configurable), worst-looking first by the local
  link facts; the record says how many were left out. Conditions read the set with *any*, *all* or *count*. `done` is
  taken if at least one observable gave a result, otherwise `no data` if none failed, otherwise `failed`.
- **Items found on the way** (a link behind a QR code or a short link) join the case as they do today. Checks that start later
  include them; checks that already ran do not run again.
- **Conditions** compare one named output of an earlier block with a value (`is`, `is not`, `at least`, `at most`,
  `contains`), joined with *all* or *any*. They are stored as data, never as code, and only offer outputs that the
  earlier blocks declare.
- **Ask the analyst** covers what a mail cannot tell: who clicked, who entered a password (the questions of Microsoft's
  phishing playbook). It does not hold the verdict. The author sets, for each answer, the lowest level it leads to (none,
  Suspicious or Dangerous). The answer is recorded and the run is scored again; it can raise the level, never lower it.

### Validation before publishing

No loop; every block reachable; every condition and input refers to an earlier block's declared output; every required
parameter set; at most 60 blocks. Publishing is refused with the list of problems, each pointing at its block. A block
whose connector is off is a warning, not an error.

## Block contract

Connectors gain two optional methods in `connectors/base.py`:

- `blocks() -> list[BlockSpec]`: `key` (stable, such as `virustotal.url`), `label`, `layer`, `accepts` (mail, url, domain,
  ip, hash, file), declared `outputs` (name, type, possible values), `params` (the existing `ConfigField`), `sends`
  (plain text: what leaves the platform and to whom), `tier` (1 authoritative, 2 strong, 3 contextual, the existing scale).
- `run_block(key, target, params) -> BlockResult`: `status` (`done`, `no_data`, `failed`), `outputs`, `facts`, `detail`.

Analysis engines get a default `blocks()`: one block per analyzer, found by asking `catalog()` for each data type (Cortex's full
list names no types), with the outputs `level` and `taxonomies`. The message itself is the engines' `mail_archive`; their `mail` is
an address. An engine that answers at once is called directly. Cortex keeps its job and webhook, and the step waits for the
ledger row. `ai_model` writes its own block, since it has no analyzer report.

**Facts** keep the shape of `url_evidence.facts.Fact`: `key`, `group`, `points`, `note`. The groups and their caps move to one
shared module, so facts that usually come together count once.

### Custom endpoints

A new connector, `custom_endpoint`, holds endpoints a CERT user or administrator defines in Settings: name, method, address, secret,
data types, the JSON fields to expose as outputs, the value that means malicious or
clean, and tier. Connector settings are a fixed list of fields, so endpoints get their own table; each secret goes in
`StoredSecret` and is never sent back to the page. Each endpoint becomes a block. A workflow can pick an endpoint but never type an address.

- The host is fixed; only the path, query or body takes the observable, encoded. Redirects are not followed.
- An endpoint on a private address is refused unless it is marked internal.
- Answers are capped at 1 MB and 30 s. Only the mapped fields are kept.

## Running

New Django app `workflows`:

| Model | Holds |
|---|---|
| `Workflow` | name, subject, draft graph, who edits it |
| `WorkflowVersion` | number, graph, published by and when; immutable |
| `WorkflowRun` | case, version, mode, state, score, level, confidence, deciding rule, start and end |
| `WorkflowStep` | run, block, observable, state, way out taken, outputs, facts, detail, duration, ledger row if any |

One task, `advance_run(run_id)`, takes a lock on the run (a busy lock means try again in 2 s, not give up), works out which blocks are ready with a pure function over the
graph and the steps, starts them as Celery tasks and returns. Each finished step calls it again. A step is claimed with a
conditional update, as `_close_engine_job` does, so a redelivered task changes nothing.

- **Failure:** two retries with a growing pause for network errors; the existing circuit breaker per connector; then
  `failed`. A failed optional block is recorded and the run goes on.
- **Time:** 60 s per direct block, the engine's own timeout for Cortex, 30 minutes per run. After that the run goes to End
  with what it has. A Cortex job still pending is recorded as late; when it answers, its step is filled in and the run is scored
  again, upwards only. The beat task that closes stale jobs also closes stale steps and wakes runs that stopped moving.

### Modes

One mode per subject, changed in Settings with CERT rights:

| Mode | Effect |
|---|---|
| `off` (default on upgrade) | nothing runs |
| `compare` | the run starts when today's analysis finalises the case. It reuses the reports that exist, starts no Cortex job and changes no verdict, report, mail or export. Only direct blocks make calls |
| `decide` | the workflow replaces the dispatch of all analyzers. `reconcile_case_core` waits for the run, not for the ledger, and applies its verdict; finalisation, events, mails and exports go on as today |

In `decide`:

- Every Check on an observable writes a ledger row and an `AnalyzerReport`, direct connectors included, as instant engines do today.
  The run also writes each observable's `ioc_level` and the case's `verdict_explanation`. MISP, TheHive, Elastic and reports read those.
- **One owner of the verdict.** A case decided by a run is always scored from that run. `rescore`, re-analysis, AI recovery and the
  replay tool call one function that picks the run or today's scorer, so the old scorer never overwrites a run. New results fill in
  the same run, keep its route and version, and can only raise the level.
- **Redo analysis** starts a new run on the current version and may land anywhere.
- All the places that start analyzers today (submission, inline mail, items found on the way, re-analysis, AI recovery, on-demand link
  analysis) go through that same choice.

Switching back to `compare` or `off` applies to new cases at once; decided cases keep their run.

## Score and level

Code decides. The first rule that applies wins and is named in the record.

**Each observable first.** `score_observable` judges each link, domain, address, IP, hash and file from its sources, unchanged: one
tier 1 source, or two tier 2 sources on the *same* item, make it Dangerous; a tier 1 "clean" can make it Safe.

**An IOC or file case** takes the group verdict that exists (`score_group`), raised by local facts about the item if there are any.

**A mail case:**

1. A deny-listed item: **Dangerous**.
2. A Dangerous item: **Dangerous**. A Suspicious item makes the case at least **Suspicious**.
3. Points: 15 or more **Dangerous**, 6 to 14 **Suspicious**. Facts about the message add up, each group to its cap. For links, domains and
   attachments only the worst item of each type counts, so a long newsletter does not become Dangerous by volume.
4. Under 6 points, every required check done, and the existing trusted-sender rule (`ai_may_be_overruled`) holds: one of our own gateways
   reports DMARC pass for a company sender, and every item is allow-listed or ours: **Safe**. Allow-listed items alone are not enough: a
   mail with no link and a forged company sender would pass. With `scoring.trusted_authserv_ids` empty (the default) no mail is Safe.
5. Otherwise **Inconclusive**, with the reason: "nothing suspicious found, sender not proven", or what could not be checked.

**Decided by the user, 2026-12-14, rule 5.** An ordinary mail from an unknown sender with nothing wrong in it is Inconclusive without AI. The other
choice was Safe. Inconclusive was chosen: a careful phishing mail also has nothing technically wrong, and no measurement yet says how
often that happens.

**Score and confidence** keep today's scales, so the rest of the product does not change: Safe 0 to 4, Suspicious 5 to 7, Dangerous 8 to 10, placed
within the band by the points; Inconclusive takes today's neutral score. Confidence is the share of the run's checks that gave an
answer, and 100 for a deny-listed item. The points, the caps and the thresholds 6 and 15 are starting values, fitted in the measurement below.

**What the layers may do**

- Connectors and AI add facts and can raise the level.
- The classifier can settle an Inconclusive case, to Safe included, when its confidence passes its threshold and every
  required block is done. It never lowers Suspicious or Dangerous.
- A question counts for points only after it passes its own measurement. Until then it may choose the route and is
  recorded, with no points.

## AI layer

### Questions

Three types, as in Jev: **yes/no** (probability of yes), **choice** (one of up to 8 options), **level** (2 to 5 ordered levels). A
question has a text, the parts of the case it may read (subject, sender, body, computed facts) and two thresholds. Between
them the answer is `unsure`, which has its own way out.

- The model only sees that question and those parts. The mail is cleaned and fenced with the code the case assistant uses.
- It cannot call anything, and its answer can only pick one of the block's ways out.
- What code can compute (dates, counts, domain comparison) is given as a fact, never asked.
- The probability comes from the model's token probabilities, adding up spellings of the same answer ("Yes", "yes").
  Checked on 2026-12-14: Ollama 0.40 returns them. A server that does not is refused by the health check.
- These probabilities are not trustworthy as they come. Each question is measured on labelled mails and its thresholds
  set there.

A new connector, `system_one`, holds the model settings (Ollama or an OpenAI-compatible server), off by default. Starting
model `qwen3:8b`: 12 of 12 on a small hand-written set. The multilingual NLI model failed the same set.

### Final summary

`ai_narration` writes it, from the record of the run instead of the raw reports. Today it only writes to the log, so storing the
text and showing it on the case page is new work. Its safety check stays: the verdict is given to the model and an answer that contradicts it is dropped. It can use a larger model than the questions.
If it fails, the rule-based explanation is shown.

### MCP

Not part of a run. The planned read-only MCP server (`docs/plans/mcp-server-backlog.md`) will give an analyst's assistant the
same record.

## Pages

**Workflows** (`/workflows`), for a new permission `manage_workflows` held by CERT and Admin. CISO and reporters do not see it.

- The list: each workflow, its current version, who published it, and the mode.
- The editor: blocks on the left grouped by layer (a connector that is off is greyed, with the reason), the graph in the
  middle, the selected block's settings on the right, including what it sends and to whom.
- Draft, **Check**, **Try on a past case**, **Publish** with a note, history with a comparison of two versions. Try uses stored
  reports and changes nothing. Reports are deleted after 30 days, so it says which answers are gone; making live calls is a separate, confirmed choice.
- Two people editing: saving over a newer draft is refused and says who changed it.
- Built on `@xyflow/react` (MIT, React 18 and later). Everything the graph does is also possible from a list of steps with
  the keyboard.

**Case page:** "How this was decided", for whoever sees analyst details today. The steps in order with their answer and the way
taken, the facts and their points, the rule that decided, what was not checked. In `compare`, today's verdict and the
workflow's side by side. Reporters see nothing new.

```
How this was decided                       Mail, version 4 · 11 s
 ✓ Sender on a list?        no
 ✓ Headers                  SPF, DKIM, DMARC missing              +6
 ✓ Links (2)                ours on a foreign host                +10
 ✓ VirusTotal               no data
 ? Asks for a password?     yes, 0.97 (qwen3:8b, not counted)
 – Cortex: URL screenshot   skipped, connector off
 = 16 points: Dangerous     rule: 15 points or more
```

(The numbers are an illustration.)

## Security and privacy

- All mail text, names and links are written by attackers. They are data in conditions, calls and prompts, never code.
- Steps store outputs and facts, not mail text. Question steps store the question, probabilities and model.
- Publishing, mode changes and custom endpoints are written to the audit log with who and when.
- The editor states for each block what leaves the platform, taken from `sends`.
- Runs are deleted with their case.
- Cortex's own analyzers are AGPL: direct blocks are written from each service's API documentation, not ported.

## Measuring, and when the workflow may decide

`manage.py workflow_compare` reports, for a set of labelled mails or past cases: the level confusion table, dangerous called
Safe, safe called Dangerous, share of Inconclusive, and which rule decided, with intervals (the `score_replay` helpers).

The switch to `decide` is made by CERT. The page shows these marks and warns when one is not met:

- on past cases with an analyst verdict, and on cases run in `compare`: dangerous called Safe, and safe called Dangerous, are no
  higher than today's analysis on the same cases;
- at least 300 labelled raw mails, 100 of them dangerous, run as files through the base checks: these have no verdict from today's
  analysis, so they measure the base against the label and fit its points;
- two weeks of `compare` on real traffic.

Inconclusive is reported, with no mark: the base alone is expected to say it more often than the classifier does.

**Mail to measure with.** The 2,267 labelled mailbox mails kept only their text. Original mails with headers, checked on 2026-12-14:

| Set | Mails | Use | Limit |
|---|---|---|---|
| phishing_pot | 300, mostly 2023 to 2026, all with authentication results | phishing | some may be plain spam; CC BY-NC 4.0: local lab tests only, credited, never shipped, never used to train or tune a paid product or service without the maintainer's permission |
| untroubled.org, 2025 | 10,830; 2,788 with an unsubscribe header | unwanted | unlabelled, some is phishing: label a sample by hand; only 538 have authentication results |
| lore.kernel.org lists | 400 sampled, all with authentication results, more available | normal, recent | technical discussions in plain text: no HTML, few attachments, 42 sender domains |
| SpamAssassin ham | 1,400 from 2002 | normal | too old, no authentication results |

Still missing: recent ordinary business mail (HTML, invoices, newsletters people asked for, shared documents). No open set was found. It
decides how many safe mails are wrongly flagged, so it has to come from the labelled mailbox, exported again with headers, or from past
cases. Each class comes from a different source, so a check that only recognises the source must not earn points: results are reported
per set, and every header check is read against how that set was collected. Rewritten or generated mails are never used here.

## Parts, each with its own plan

1. **Engine and base:** the app, block contract, base blocks, scoring, starter mail workflow, `compare` mode, "How this was
   decided", `workflow_compare`. Cortex and existing engines as blocks. The workflow is loaded from a file.
   In `compare` every report already exists, so a run is one task that walks the graph; waiting on Cortex, parallel steps and
   `advance_run` come with part 3 (slow direct calls) and part 5 (`decide`). The connector methods `blocks()` and `run_block()` come with part 3,
   their first user; part 1 reads engine results through one reputation block. Conditions and their outputs are complete.
1b. **Mail checklist:** the gaps between the base checks and a full checklist of what a mail can tell, added as steps of the
   starter mail workflow (see "Mail checklist" below). Built after part 1, before the editor.
2. **Editor page:** editor, versions, try on a past case, `manage_workflows`.
3. **Direct connectors:** `custom_endpoint`, then VirusTotal and the Cortex analyzers that fail or are slow.
4. **AI layer:** `system_one`, question blocks, classifier block, summary from the record, per-question measurement.
5. **`decide`, one subject at a time:** mail, then IOC, then file, each with its starter workflow.

Parts 1 and 2 are useful with no AI. Part 4 can start once part 1 is in. Part 5 waits for the measurement.

## Mail checklist (part 1b)

Source: the signal and layer tables and the three routes (internal, external, probable spoofing) of the maintainer's
whiteboard, 2026-12-14. Each line is one step of the starter mail workflow, and each step records what it found, that it
found nothing, or that it did not run.

| Step | Check | Part |
|---|---|---|
| Allow and deny lists | `base.lists` | 1 |
| Where the mail comes from: company, company spoofed, external, unknown | `base.origin` | 1b |
| Sender authentication, headers and route | `base.headers` | 1 |
| Sender identity and conversation | `base.conversation`, `base.domains` | 1 |
| Links | `base.links` (1b adds shorteners) | 1, 1b |
| Shown address differs from the target, QR codes | `base.link_text` | 1b |
| Content: forms, scripts, hidden text, image-only mail, text aimed at an AI | `base.content` | 1b |
| Wording: payment, credentials, urgency (English and French) | `base.wording` | 1b |
| Attachments | `base.attachments` | 1 |
| Context: the sender in earlier reported mails | `base.seen_before` | 1b |
| Reputation | `connector.reputation` | 1 |

Choices:

- **Origin informs, it does not route around checks.** A compromised internal account sends authentic mail, so every
  route runs every check.
- **Spoofing needs a trusted gateway.** "Company spoofed" means the sender's domain is ours and a server named in
  `scoring.trusted_authserv_ids` says DMARC failed. With no such server the origin is `unknown`.
- **Microsoft 365 internal headers are not read.** They can only be believed where the gateway removes copies written by
  the sender. That is a property of the deployment and has to be confirmed first.
- **Existing detectors are reused:** `find_link_mismatches` and `content_flags` (today advice only), and the QR codes the
  case already recorded. A check never calls the renderer.
- **Context is weak and gives no points.** Only reported mails are known, so a real first contact cannot be told. That
  needs mailbox access (a connector, later). Campaigns stay with the campaign detection that already runs.
- **Points are starting proposals.** In `compare` they change no verdict. phishing_pot is used to see what fires, never to
  choose a shipped value.
- **Later, as connector blocks** (part 3): sending IP reputation, country and ASN, domain age (RDAP, off by default),
  logo recognition.

## Testing

- Pure functions (ready blocks, conditions, validation, scoring) by table tests: skipped branches, joins, failed and empty
  steps, 0, 1 and 21 observables.
- In `decide`, re-analysis, AI recovery, a late Cortex answer and an analyst's answer never bring back the old scorer or lower a level.
- Two steps finishing at the same moment: the run still goes on.
- `compare` writes nothing outside the `workflows` tables: asserted on a case's rows, deliveries and outgoing mail.
- A redelivered task, a dead worker and a run past its time limit each end in one finished run.
- Hostile text in every field of a mail: no effect on the route other than through declared outputs.
- Custom endpoints: private address, redirect, oversized and slow answers, observable containing `../`, `?` and `@`.
- Permissions for CERT, Admin, CISO and reporter on every endpoint.
- Keyboard-only creation of a workflow.

## Left to the builder

Table and field details, the layout algorithm, the exact look of the editor, and the content of the starter workflow within
the base blocks listed above.
