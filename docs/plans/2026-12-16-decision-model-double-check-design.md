# Decision model double-check: design

Status: approved on 2026-12-16, with two-step questions added the same day. Nothing is built in the product.
Follows [ai-system1-backlog.md](ai-system1-backlog.md).

## Intent

A local decision model reads each finalised mail a second time and checks what the analysis concluded.
Where it confidently finds a problem the verdict missed, the case is challenged so an analyst looks.

**Goals:** catch misses; show a reason for every challenge; keep mail on the platform; work inside Suspicious and on
its own.

**Non-goals:** deciding or changing a verdict; judging hashes or bare IP addresses; replacing any check or the
classifier.

**Anti-goals:** flooding analysts; a manipulated mail becoming safer; machine challenges used as training labels.

## Approaches

| | How | Trade-off |
|---|---|---|
| **A. One core, two doors (chosen)** | A module with no Django imports, used by a workflow check and by standalone tools | Least code, one place for questions |
| B. A connector | `decision_model` in the connector framework | On/off and circuit breaker for free, but standalone use needs Django |
| C. A service | Own container and API | Cleanest split, one more thing to run and secure |

The owner picked A. A can later become B without changing the core.

## Flow

    Cortex + AI classifier -> verdict -> workflow checks -> decision model (two steps) -> rules -> challenge | note | nothing | incomplete

It runs after finalisation, beside compare mode, when every analyzer and the classifier have answered.

## State sent to the model

Named fields built by code: `sender_name`, `sender_address`, `reply_to`, `subject`, `body` (visible text, cut to
6,000 characters), `link_hosts`, `attachment_names`. No raw headers. Questions name fields in backticks.

## Questions

One thing each, worded so that yes means it is there.

`noul` (yes or no, a probability):

- `credentials`: does `body` ask for a password, a code or personal data?
- `payment`: does it ask the reader to send money?
- `bank_change`: does it say that bank details or where to send money have changed?
- `phone`: does it ask the reader to phone a number?
- `open`: does it ask the reader to open a file or a link?
- `pressure`: does it push with urgency or a threat?
- `authority`: does the sender claim to be an authority or a colleague?
- `secrecy`: does it ask to keep this quiet or to skip the usual process?
- `offer`: does it promise something too good to be true?
- `link_mismatch`: do `link_hosts` not fit who the sender claims to be?

`choice`: `kind`, what the mail wants done (sign in, pay, open or install, phone, advertise, inform).

`score`: `stake`, what is at risk if the reader does it (nothing; time or advertising; an account, money or control of
a computer). Used only to order the analysts' queue.

Cues come from the NIST Phish Scale (TN 2276), NCSC, FBI IC3 and MITRE ATT&CK T1566. The wording is ours: the
vendor publishes no phishing examples.

## Two steps

Time grows with each question (see Open), so the model is asked only what can still change the outcome.

1. `bank_change`, `credentials`, `payment`, `phone`.
2. Only when the verdict is Safe or Inconclusive, `bank_change` is not a yes and one of the other three is:
   `pressure`, `authority`, `secrecy`, and `link_mismatch` when `credentials` is a yes.

The challenge rule gives the same result as asking everything at once. `open`, `offer`, `kind`, `stake` and the
picture questions wait for a later, optional pass. A body cut at 6,000 characters is never reported as nothing found:
without a challenge it is incomplete.

## Rules

Answers: 0.7 and above is yes, 0.3 and below is no, between is unsure. These are the vendor's starting values; the
challenge thresholds are set from measured results, not kept from here. Threshold the probability, not `confidence`.

| Case | Outcome |
|---|---|
| Verdict Safe or Inconclusive, and any of: `bank_change`; `credentials`, `payment` or `phone` together with `pressure`, `authority` or `secrecy`; `link_mismatch` with `credentials` | Challenge |
| The model disagrees with one check, or verdict Dangerous and nothing found | Note on the case |
| Agreement, or unsure | Nothing |
| An analyzer, the classifier or the model did not answer | Incomplete, never counted as verified |

"Verified" means only "nothing contradicts". It never closes or lowers a case.

`bank_change` triggers alone because quiet payment fraud pushes with nothing: a first draft of this rule missed it
on a made-up example. Legitimate bank changes will be challenged too, which matches the FBI IC3 advice to verify them
through another channel.

Known weak points: a real mail that asks for a password change with urgency and an authority may be challenged if it
reads as asking for the password; a fraud worded without any push, payment or bank change is missed.

## Images

Tested on pages drawn for an invented company (11 cases, all right): `d3` reads a password or payment request that
exists only in a picture, tells a genuine logo from an altered one when both are given, and notices a company name in
a picture that does not fit the sender's domain. Clean, large differences only: rescaled or recompressed logos and
close copies are untested.

The current mail preview cannot feed this: the renderer is offline, remote images are dropped on purpose and nothing
turns `cid:` attachments into inline data. So the images sent to the model are the mail's own attached or inline image
files, taken from the stored mail. Remote images are never fetched (tracking).

Added questions when the mail holds images: `picture_ask` (does the picture ask for a password or a payment?) and
`brand_mismatch` (does the company shown not fit `sender_address`?). Both feed the note, not the challenge, until
measured. Logo comparison needs the company's genuine logos as a setting, and is a later step.

## Challenge

A second automatic challenge service beside `HypercareChallengeService`: its own timeline wording, not counted in
the reporter's statistics, no label-ledger row. Off switch and daily cap. It starts in record-only mode ("would have
challenged").

## Storage and safety

Per run: question version, model tag, probabilities, outcome. No mail text. Mail text is data: the model returns only
typed numbers, so it cannot issue instructions, but it can still move the numbers, which is why the model can only
add suspicion.

## Standalone

The same module behind a command line, and a Langflow flow offered over MCP.

## Model

`d3:2b` through Ollama `/v1/systemone` (needs Ollama 0.40.9 or later).

## Before switching challenges on

The numbers are proposals for the owner to set. All are measured on the challenge rule above, not on single answers.

1. **Catches:** on labelled mails with their headers, the rule challenges at least a third of the dangerous mails the
   classifier calls safe.
2. **Noise:** it challenges at most 2% of the safe mails whose verdict is Safe or Inconclusive.
3. **Record only:** at least two weeks on real traffic, the daily count stays under the cap, and analysts agree with at
   least half of the "would have challenged" cases.

The earlier study's mails hold text only (no sender, links or images), and its run uses the earlier five questions.
It compares `d3` with the first model; it cannot settle 1 or 2 for this rule. Those need a set with headers.

## Open

- CPU-only speed, measured on 2026-12-16 (i7-13850HX, d3:2b, Ollama with no GPU, 14 threads, one run
  each, made-up mail): all 12 questions took 75 to 99 s with a 1,500-character body and 200 to 272 s
  with 6,000. Time grows with the number of questions: 1 question took 6 s and 17 s, 3 took 19 s and
  51 s. A production CPU was not measured. The backlog assumes no GPU in production.
- Some requests return a reply that is not JSON. Cause unknown: the client retries, then reports incomplete.
- Close logo copies and poor-quality images are untested.
- Whether an existing check already flags "call this number".

## Left to the builder

Module layout, storage schema, the check's name and the test cases.
