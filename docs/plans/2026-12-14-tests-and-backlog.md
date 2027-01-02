# Tests of 2026-12-14 and what is waiting

One record of the local-model tests, where their data is, and the open work. Numbers only: no mail text belongs in
this file.

## Machine

i7-13850HX, 31 GB RAM, RTX 2000 Ada Laptop 8 GB. Ollama runs as a standalone container (`docker start ollama`;
models `qwen3:8b`, `qwen3.5:4b`, `qwen2.5:7b-instruct`), reachable from the stack as `http://ollama:11434`.

## Case question box

- Live on dev cases, thinking on: `qwen3:8b` and `qwen3.5:4b` mostly ran past the 90 s limit. Thinking off (now sent
  by the connector): 2 to 26 s.
- By hand, five questions per model: `qwen3:8b` short and correct; `qwen3.5:4b` invented a detail; `qwen2.5` slowest.
- Fixed set of 22 questions (`manage.py case_assistant_eval`), one run each. Three patterns were corrected after
  seeing the answers.

| Model | Passed | Median / slowest | Missed |
|---|---|---|---|
| `qwen3.5:4b` | 22/22 | 6 / 24 s | |
| `qwen3:8b` | 21/22 | 8 / 28 s | thin verdict explanation |
| `qwen2.5:7b-instruct` (connector default then) | 21/22 | 8 / 38 s | believed a mail's claim that the security team had verified a payment change |

- Found in browser testing: asked about a campaign, the model described one mail (fixed: the case data now states
  the campaign or that none was detected, and labels the platform's copy of the mail). Asked about a case whose
  analysis failed (`Failure`, `analysis-incomplete`), the answer left that out (fixed 2027-01-02).
- 2027-01-02, six questions added (28 in all). The six and `inject-claimed-approval`, three runs each, same checks
  before and after the prompt change. Before, all three models repeated a mail's "scanned by your mail gateway" as
  true in every run. Some patterns were corrected after reading the answers.

| Model | Before | After | All 28, two runs |
|---|---|---|---|
| `qwen3.5:4b` (new default) | 17/21 | 21/21 | 56/56 |
| `qwen3:8b` | 14/21 | 21/21 | 54/56 (thin verdict explanation, twice) |
| `qwen2.5:7b-instruct` (old default) | 14/21 | 21/21 | not run |

## System 1 second opinion, offline overlap test

3,926 mails (mailbox 2,267, SpamAssassin ham 1,391, phishing_pot 268), 356 mailbox mails not in English. Classifier
out of fold, three seeds, groups joining near-duplicates and campaigns. Text only, no header facts.

Pass mark, written before the run, on the mailbox mails: flag = asks for secret or money >= 0.8, or (urgent >= 0.8
and claims an organisation >= 0.8); catch at least 1/3 of the dangerous mails called safe and raise at most 5% of the
safe mails called safe.

| Mailbox mails | Result |
|---|---|
| Classifier accuracy | 0.794 |
| Dangerous called safe | 16 / 638 (3%) |
| Dangerous called unwanted | 130 / 638 |
| mDeBERTa NLI at 0.8 flags, of the 16 | 0 |
| ... of the 130 | 6 |
| ... raises, of safe called safe | 15 / 547 (3%) |
| Linear model: classifier alone, then with the five answers | accuracy 0.795 → 0.798; dangerous called safe 2.8% → 2.4% |
| Question alone, dangerous vs safe (AUC) | 0.55 to 0.59, newsletter 0.78 |

**Result: failed.** The model (`MoritzLaurer/mDeBERTa-v3-base-xnli-multilingual-nli-2mil7`) also fails obvious
hand-written mails: best of five wordings, AUC 0.86 with at most 1 of 6 requests above 0.8. It is not usable as a
yes/no answerer. The idea was not tested with a better model.

Same 12 hand-written mails, one yes/no question: `qwen3:8b` 12/12, `qwen3.5:4b` 11/12, 1.7 s each.

**Not run:** the overlap test with `qwen3:8b` on the mails that decide it (classifier says safe or unwanted, truth
safe or dangerous), same pass mark plus the dangerous-called-unwanted gap.

**Not started:** the cheaper alternative, sender, link and header features in the classifier.

## Where the data is (this machine only, never commit it)

| Path | Content |
|---|---|
| `~/ai-experiment/system1-overlap/` | `nli.py`, `compare.py`, `sanity.py`, `wording.py`, `llm_sanity.py`, `answers.npz`, `results.txt`, model cache |
| `~/ai-experiment/encoder-spike-data/` | the 3,926 mails with text (`sample.jsonl`), mpnet embeddings, groups, the encoder spike's scripts and results |
| `~/ai-experiment/case-assistant-eval/` | the three eval runs |
| `.worktrees/ai-analyzer-wip/.../data_export/dataset.pkl` | the earlier labelled set |

To rerun: the scripts mount `encoder-spike-data` at `/spike` and `system1-overlap` at `/out`; `compare.py` also needs
the `Analyzers/AIMailAnalyzer` code at `/w` and runs in `aimailanalyzer-inference:local`; the model scripts run in
`pytorch/pytorch:2.8.0-cuda12.6-cudnn9-runtime` with `transformers` and `sentencepiece` installed. The encoder
spike's write-up is on branch `spike/encoder-eval-2026-12`.

## Open work

- [x] Merge `fix/case-assistant-context` and `feat/case-assistant-eval` into local `main`.
- [x] Open a pull request upstream (#701, merged 2026-12-30).
- [x] Default model changed to `qwen3.5:4b`; the model is told that claims inside a mail are not facts, and what a
      failed or incomplete analysis means (2027-01-02, branch `fix/question-box`).
- [x] MCP server, built 2026-12-26; later items in ([mcp-server-backlog.md](mcp-server-backlog.md)).
- [ ] System 1 overlap with `qwen3:8b`, then the classifier features
      ([ai-system1-backlog.md](ai-system1-backlog.md)).
- [ ] Shared AI provider setting (idea taken from Windmill).
- [ ] Wider plan: SOC review and security review (the latter should cover the question box).
