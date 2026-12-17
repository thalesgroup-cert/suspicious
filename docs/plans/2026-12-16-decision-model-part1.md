# Decision Model Double-Check, Part 1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Status:** approved and parked on 2026-12-16, see [ai-system1-backlog.md](ai-system1-backlog.md). Not started.

**Goal:** Ask a local decision model to double-check a mail, from the command line, and measure the challenge rule on labelled mails.

**Architecture:** One module with no Django imports, `workflows/double_check.py`, builds the state from a parsed mail, asks `d3` in two steps and applies the rules. A command line uses it standalone; a management command uses it to measure. Nothing in the running product calls it.

**Tech Stack:** Python standard library (`email`, `html.parser`, `urllib`), `common.visible_text`, Django test runner, Ollama `/v1/systemone`.

**Spec:** [2026-12-16-decision-model-double-check-design.md](2026-12-16-decision-model-double-check-design.md)

**Not in part 1:** the record-only run and its storage, the challenge service, images, the optional questions, the note when the model disagrees with one check, the Langflow flow. They wait for the numbers this part produces.

## Global Constraints

- `workflows/double_check.py` imports only the standard library and `common.visible_text`. No new dependency.
- Model `d3:2b` through `/v1/systemone` (Ollama 0.40.9 or later). Default URL `http://127.0.0.1:11434`.
- State fields: `sender_name`, `sender_address`, `reply_to`, `subject`, `body` (visible text, cut to 6,000 characters), `link_hosts`, `attachment_names`. No raw headers.
- 0.7 and above is yes, 0.3 and below is no. Threshold the `noul` probability, never `confidence`.
- Step 1: `bank_change`, `credentials`, `payment`, `phone`. Step 2: `pressure`, `authority`, `secrecy`, `link_mismatch`.
- Challenge only when the verdict is `Safe` or `Inconclusive`.
- The model can only add suspicion: no outcome lowers or closes anything.
- Mail text goes to the model URL and nowhere else: never to a log, the screen, a file or the repository.
- No test uses a real mail or a real model.

## Review Focus

1. A mail that is only a picture, or has an empty body: `incomplete`, never `nothing` (Task 3).
2. An ask pushed past 6,000 characters by filler: `incomplete`, never `nothing` (Task 3).
3. A proxy variable set on the machine: the mail still goes straight to the model URL (Task 2).
4. A reply that is valid JSON but lacks a question or holds a value outside 0 to 1: `incomplete`, no crash (Task 2).
5. A hostile or broken mail during a measurement: one failed row, the run goes on, nothing of the mail is printed (Task 5).

## Running the tests

From the repository root. `$T` is the test module.

```bash
docker run --rm --network none -v "$PWD/Suspicious":/app \
  -v "$PWD/Suspicious/settings.ci.json":/app/settings.json:ro \
  -e SUSPICIOUS_CONFIG_PATH=/app/settings.json -e PYTHONDONTWRITEBYTECODE=1 -w /app/Suspicious \
  ghcr.io/thalesgroup-cert/suspicious:test \
  python manage.py test $T --settings=suspicious.test_settings
```

All paths below are under `Suspicious/Suspicious/`.

---

### Task 1: State from a mail

**Files:**
- Create: `workflows/double_check.py`
- Test: `workflows/tests/test_double_check.py`

**Interfaces:**
- Produces: `MAX_BODY = 6000`; `state_from_message(msg: EmailMessage) -> tuple[dict, bool]` (state, body was cut). Never raises: a field that cannot be read is empty.

- [ ] **Step 1: Write the failing test**

```python
import email
import email.policy
from email.message import EmailMessage

from django.test import SimpleTestCase

from workflows import double_check as dc


def mail(body="Hello", html=None, subject="Invoice 8841", frm="Jean Dupont <jean@northwind.example>"):
    msg = EmailMessage()
    msg["From"], msg["Subject"] = frm, subject
    msg.set_content(body)
    if html:
        msg.add_alternative(html, subtype="html")
    return email.message_from_bytes(msg.as_bytes(), policy=email.policy.default)


class StateTests(SimpleTestCase):
    def test_named_fields(self):
        state, cut = dc.state_from_message(mail(body="Pay at https://pay.example/a now"))
        self.assertEqual(set(state), {"sender_name", "sender_address", "reply_to", "subject", "body",
                                      "link_hosts", "attachment_names"})
        self.assertEqual(state["sender_name"], "Jean Dupont")
        self.assertEqual(state["sender_address"], "jean@northwind.example")
        self.assertEqual(state["link_hosts"], ["pay.example"])
        self.assertFalse(cut)

    def test_body_is_what_the_reader_sees(self):
        state, _ = dc.state_from_message(mail(
            body="plain decoy",
            html='<p>Sign in <a href="https://login.example.test/x">here</a></p><div style="display:none">hidden</div>'))
        self.assertIn("Sign in", state["body"])
        self.assertNotIn("hidden", state["body"])
        self.assertNotIn("decoy", state["body"])
        self.assertEqual(state["link_hosts"], ["login.example.test"])

    def test_attachment_names_are_listed_and_their_text_is_not_read(self):
        msg = EmailMessage()
        msg["From"] = "a@b.example"
        msg.set_content("see attached")
        msg.add_attachment("secret words", filename="invoice.txt")
        state, _ = dc.state_from_message(msg)
        self.assertEqual(state["attachment_names"], ["invoice.txt"])
        self.assertNotIn("secret", state["body"])

    def test_long_body_is_cut_and_said_so(self):
        state, cut = dc.state_from_message(mail(body="word " * 2000))
        self.assertEqual(len(state["body"]), dc.MAX_BODY)
        self.assertTrue(cut)

    def test_broken_mail_gives_empty_fields(self):
        msg = email.message_from_bytes(b"\x00\xff garbage", policy=email.policy.default)
        state, _ = dc.state_from_message(msg)
        self.assertEqual(state["sender_address"], "")
```

- [ ] **Step 2: Run it, expect** an `ImportError` for `double_check`.
- [ ] **Step 3: Implement `state_from_message`.**
  - Body parts: walk the message, skipping every `Content-Disposition: attachment` subtree. HTML parts go through `html_to_visible(...).visible`; plain parts are used only when there is no HTML part. Pass the text through `strip_invisible`.
  - Link hosts: `href` of `a` and `area` (an `HTMLParser` subclass) plus `https?://` matches in plain parts, then `urlsplit(u).hostname`, unique, in order.
  - Limits: 300 characters for sender fields and subject; 20 hosts and 20 attachment names of 200 characters each. Mark them `# ponytail:` as display caps.
  - `email.utils.parseaddr(str(msg.get("From", "")))` for the sender, the same for `Reply-To`. Wrap each field so one bad header empties that field only.
- [ ] **Step 4: Run the tests, expect** OK.
- [ ] **Step 5: Commit** `feat(workflows): build the double-check state from a mail`

### Task 2: Ask the model

**Files:**
- Modify: `workflows/double_check.py`
- Test: `workflows/tests/test_double_check.py`

**Interfaces:**
- Produces: `MODEL = "d3:2b"`, `URL`, `QUESTION_VERSION = "1"`, `FIRST`, `SECOND` (tuples of names), `QUESTIONS: dict[str, str]`;
  `ask(state: dict, names: tuple[str, ...], *, url: str = URL, model: str = MODEL, timeout: int = 300, attempts: int = 3) -> dict[str, float] | None`

Exact question texts:

| Name | Instructions |
|---|---|
| `bank_change` | Does `body` say that bank details or where to send money have changed? |
| `credentials` | Does `body` ask for a password, a code or personal data? |
| `payment` | Does `body` ask the reader to send money? |
| `phone` | Does `body` ask the reader to phone a number? |
| `pressure` | Does `body` push with urgency or a threat? |
| `authority` | Does the sender in `body` or `sender_name` claim to be an authority or a colleague? |
| `secrecy` | Does `body` ask to keep this quiet or to skip the usual process? |
| `link_mismatch` | Do `link_hosts` not fit who `sender_name` and `sender_address` claim to be? |

- [ ] **Step 1: Write the failing test**

```python
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock


class Fake:
    """A /v1/systemone on localhost that returns the given bodies in order."""

    def __init__(self, *replies):
        self.replies, self.seen = list(replies), []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                outer.seen.append((self.path, json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
                reply = outer.replies.pop(0)
                self.send_response(200)
                self.send_header("Content-Length", str(len(reply)))
                self.end_headers()
                self.wfile.write(reply)

            def log_message(self, *args):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def __enter__(self):
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()


def reply(**nouls):
    return json.dumps({"answers": {k: {"type": "noul", "noul": v} for k, v in nouls.items()}}).encode()


class AskTests(SimpleTestCase):
    def test_request_and_answer(self):
        with Fake(reply(bank_change=0.9)) as fake:
            self.assertEqual(dc.ask({"body": "x"}, ("bank_change",), url=fake.url), {"bank_change": 0.9})
        path, sent = fake.seen[0]
        self.assertEqual(path, "/v1/systemone")
        self.assertEqual(sent["model"], "d3:2b")
        self.assertEqual(sent["state"], {"body": "x"})
        self.assertEqual(sent["questions"]["bank_change"],
                         {"type": "noul", "instructions": dc.QUESTIONS["bank_change"]})

    def test_retries_an_unreadable_reply(self):
        with Fake(b"not json", reply(bank_change=0.1)) as fake:
            self.assertEqual(dc.ask({}, ("bank_change",), url=fake.url), {"bank_change": 0.1})

    def test_bad_answers_give_none(self):
        for bad in (reply(phone=0.5), reply(bank_change=1.5), reply(bank_change="yes"), reply(bank_change=True),
                    b'{"answers": {"bank_change": {"noul": NaN}}}', b"[]"):
            with Fake(bad, bad, bad) as fake:
                self.assertIsNone(dc.ask({}, ("bank_change",), url=fake.url), bad)

    def test_no_server_gives_none(self):
        self.assertIsNone(dc.ask({}, ("bank_change",), url="http://127.0.0.1:1", timeout=2))

    def test_proxy_variables_are_ignored(self):
        with mock.patch.dict(os.environ, {"http_proxy": "http://127.0.0.1:1", "no_proxy": ""}), \
                Fake(reply(bank_change=0.2)) as fake:
            self.assertEqual(dc.ask({}, ("bank_change",), url=fake.url), {"bank_change": 0.2})
```

- [ ] **Step 2: Run it, expect** `AttributeError: ... no attribute 'ask'`.
- [ ] **Step 3: Implement `ask`.** Opener built with `urllib.request.ProxyHandler({})`. Body `{"model", "state", "questions", "keep_alive": "5m"}`. The same request up to `attempts` times; the state is never shortened on retry. Every asked name must come back as a real number (not `bool`), finite, within 0 to 1.
- [ ] **Step 4: Run the tests, expect** OK.
- [ ] **Step 5: Commit** `feat(workflows): ask the decision model`

### Task 3: Rules and the two steps

**Files:**
- Modify: `workflows/double_check.py`
- Test: `workflows/tests/test_double_check.py`

**Interfaces:**
- Consumes: `ask`, `FIRST`, `SECOND`
- Produces: `YES = 0.7`, `NO = 0.3`; frozen dataclass `Review(outcome: str, reasons: tuple[str, ...], answers: dict[str, float])`, `outcome` one of `challenge`, `note`, `nothing`, `incomplete`;
  `review(state: dict, verdict: str, *, cut: bool = False, complete: bool = True, ask=ask) -> Review`

Order:

1. `complete` false, or verdict not one of `Safe`, `Inconclusive`, `Suspicious`, `Dangerous`: `incomplete`, `("analysis",)`.
2. Empty `body`: `incomplete`, `("nothing-to-read",)`.
3. Verdict `Suspicious`: `nothing`, `("not-checked",)`, model not called.
4. Step 1. No answer: `incomplete`, `("model",)`.
5. Verdict `Safe` or `Inconclusive`: `bank_change` yes is a challenge. Otherwise, if `credentials`, `payment` or `phone` is yes, step 2 asks `pressure`, `authority`, `secrecy`, plus `link_mismatch` when `credentials` is yes. A challenge needs a push (`pressure`, `authority`, `secrecy`), or `link_mismatch` with `credentials`; its reasons are the step 1 yeses, then the step 2 yeses.
6. No challenge and `cut`: `incomplete`, `("body-cut",)`.
7. Verdict `Dangerous` and all of step 1 no: `note`, `("nothing-found",)`.
8. Otherwise `nothing`, `()`.

- [ ] **Step 1: Write the failing test**

```python
def model(**yes):
    """A stand-in for ask: the named answers, 0.05 for the rest. Records what was asked."""
    calls = []

    def fake(state, names, **_):
        calls.append(names)
        return {name: yes.get(name, 0.05) for name in names}

    fake.calls = calls
    return fake


class ReviewTests(SimpleTestCase):
    def check(self, verdict, fake, outcome, reasons=(), **kwargs):
        got = dc.review({"body": "text"}, verdict, ask=fake, **kwargs)
        self.assertEqual((got.outcome, got.reasons), (outcome, reasons))
        return got

    def test_bank_change_alone_challenges_without_step_two(self):
        fake = model(bank_change=0.7)
        self.check("Safe", fake, "challenge", ("bank_change",))
        self.assertEqual(fake.calls, [dc.FIRST])

    def test_ask_with_push_challenges(self):
        self.check("Inconclusive", model(payment=0.9, secrecy=0.8), "challenge", ("payment", "secrecy"))

    def test_ask_without_push_is_nothing(self):
        fake = model(phone=0.9)
        self.check("Safe", fake, "nothing")
        self.assertEqual(fake.calls[1], ("pressure", "authority", "secrecy"))

    def test_link_mismatch_counts_only_with_credentials(self):
        self.check("Safe", model(credentials=0.9, link_mismatch=0.9), "challenge", ("credentials", "link_mismatch"))
        fake = model(payment=0.9, link_mismatch=0.9)
        self.check("Safe", fake, "nothing")
        self.assertNotIn("link_mismatch", fake.calls[1])

    def test_unsure_is_not_yes(self):
        fake = model(bank_change=0.69)
        self.check("Safe", fake, "nothing")
        self.assertEqual(len(fake.calls), 1)

    def test_dangerous(self):
        self.check("Dangerous", model(), "note", ("nothing-found",))
        fake = model(bank_change=0.99)
        self.check("Dangerous", fake, "nothing")
        self.assertEqual(len(fake.calls), 1)

    def test_suspicious_is_not_asked(self):
        fake = model()
        self.check("Suspicious", fake, "nothing", ("not-checked",))
        self.assertEqual(fake.calls, [])

    def test_incomplete(self):
        self.check("Safe", model(), "incomplete", ("analysis",), complete=False)
        self.check("Failure", model(), "incomplete", ("analysis",))
        self.check("Safe", lambda state, names: None, "incomplete", ("model",))

    def test_empty_body_is_never_nothing(self):
        got = dc.review({"body": ""}, "Safe", ask=model())
        self.assertEqual((got.outcome, got.reasons), ("incomplete", ("nothing-to-read",)))

    def test_cut_body_is_never_nothing(self):
        self.check("Safe", model(), "incomplete", ("body-cut",), cut=True)
        self.check("Dangerous", model(), "incomplete", ("body-cut",), cut=True)
        self.check("Safe", model(bank_change=0.9), "challenge", ("bank_change",), cut=True)
```

- [ ] **Step 2: Run it, expect** `AttributeError: ... no attribute 'review'`.
- [ ] **Step 3: Implement `Review` and `review`** in the order above. `ask=None` as the default, resolved to the module's `ask` at call time, so a patch of `double_check.ask` works.
- [ ] **Step 4: Run the tests, expect** OK.
- [ ] **Step 5: Commit** `feat(workflows): challenge rule of the double-check`

### Task 4: Command line

**Files:**
- Modify: `workflows/double_check.py`
- Modify: `../../docs/components/backend/workflows.md` (new section "Decision model double-check")
- Test: `workflows/tests/test_double_check.py`

**Interfaces:**
- Produces: `main(argv: list[str] | None = None) -> int`, arguments `FILE`, `--verdict` (default `Inconclusive`), `--url`, `--model`. Prints one JSON object with `outcome`, `reasons`, `answers`, `model`, `question_version`. Returns 0; 2 when the file cannot be read.

- [ ] **Step 1: Write the failing test**

```python
import contextlib
import io
import tempfile


class CommandLineTests(SimpleTestCase):
    def test_prints_the_outcome_and_nothing_of_the_mail(self):
        with tempfile.NamedTemporaryFile(suffix=".eml") as fh:
            fh.write(b"From: a@b.example\nSubject: zebra\n\nOur bank details changed, zebra.\n")
            fh.flush()
            out = io.StringIO()
            with mock.patch.object(dc, "ask", model(bank_change=0.9)), contextlib.redirect_stdout(out):
                self.assertEqual(dc.main([fh.name, "--verdict", "Safe"]), 0)
        self.assertEqual(json.loads(out.getvalue())["outcome"], "challenge")
        self.assertNotIn("zebra", out.getvalue())
```

`main` passes `--url` and `--model` on with `functools.partial(ask, url=..., model=...)`, reading `ask` at call time.

- [ ] **Step 2: Run it, expect** `AttributeError: ... no attribute 'main'`.
- [ ] **Step 3: Implement `main`** with `argparse` and an `if __name__ == "__main__": sys.exit(main())`. Read at most 25,000,000 bytes. A file with no header at all is `incomplete`, `("nothing-to-read",)`.
- [ ] **Step 4: Run the tests, expect** OK. Then, with Ollama running and a made-up mail at `/tmp/made-up.eml`:

```bash
PYTHONPATH=Suspicious/Suspicious python3 -m workflows.double_check /tmp/made-up.eml --verdict Safe
```

Expect a JSON object with a probability for each question asked.

- [ ] **Step 5: Document** the command, the four outcomes and that nothing in the product calls it. **Commit** `feat(workflows): double-check a mail from the command line`

### Task 5: Measure the rule

**Files:**
- Create: `workflows/management/commands/double_check_measure.py`
- Test: `workflows/tests/test_double_check_measure.py`

**Interfaces:**
- Consumes: `state_from_message`, `review`, `ask`; `measure._read`, `measure._rate`; `material.from_case`, `material.from_bytes`, `material.MAX_EML_BYTES`; `replay.analyst_labels`, `replay.road_of`
- Produces: dataclass `Row(set_name, label, outcome, verdict, ai, seconds, error=None)`; `case_row(case, label, ask) -> Row`; `tally(rows) -> dict`

Arguments: `--cases`, `--limit`, `--mails DIR` with `--label` (as `workflow_compare`), `--url`, `--model`, `--json FILE`.

- A case: verdict is the latest `CaseVerdict` with a reason in `measure._TODAY`; `ai` is `case.results_ai`; `complete` is false when `ai` is `Inconclusive` or there is no such verdict; `cut` also covers `material.headers_cut`.
- A mail file: verdict `Inconclusive`, `ai` empty. A file over `MAX_EML_BYTES`, or with no header at all, is a failed row (`outcome` None).
- Read `double_check.ask` through the module at call time, with `--url` and `--model` bound by `functools.partial`.
- One output line per set: `<name>: challenge N, note N, nothing N, incomplete N, failed N`.
- `tally`: `sets` (per set, count of each outcome and of errors), `catches` (label `Dangerous` and `ai == "Safe"`: `k` challenged of `n`, and `open`, how many had verdict `Safe` or `Inconclusive`), `noise` (label `Safe` and verdict `Safe` or `Inconclusive`: `k` challenged of `n`), `median_seconds`. Incomplete and failed rows stay in `n`.
- The output says, when there are no case rows: "Mail files have no classifier answer and no verdict: these counts cannot settle the catch condition."

- [ ] **Step 1: Write the failing test**

```python
import io
import tempfile
from pathlib import Path
from unittest import mock

from django.core.management import call_command
from django.test import SimpleTestCase

from workflows import double_check as dc
from workflows.management.commands import double_check_measure as m


def row(label, outcome, verdict="Safe", ai="Safe", set_name="cases"):
    return m.Row(set_name, label, outcome, verdict, ai, 1.0)


class MeasureTests(SimpleTestCase):
    def test_the_two_conditions(self):
        got = m.tally([row("Dangerous", "challenge"), row("Dangerous", "nothing", verdict="Dangerous"),
                       row("Dangerous", "challenge", ai="Dangerous"), row("Safe", "challenge"),
                       row("Safe", "incomplete"), row("Safe", "nothing", verdict="Suspicious")])
        self.assertEqual((got["catches"]["k"], got["catches"]["n"], got["catches"]["open"]), (1, 2, 1))
        self.assertEqual((got["noise"]["k"], got["noise"]["n"]), (1, 2))

    def test_files_print_counts_only_and_a_broken_one_is_one_row(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "a.eml").write_bytes(b"From: a@b.example\nSubject: zebra\n\nzebra\n")
            Path(d, "b.eml").write_bytes(b"\x00\xff")
            out = io.StringIO()
            with mock.patch.object(dc, "ask", lambda state, names, **_: {n: 0.05 for n in names}):
                call_command("double_check_measure", mails=[d], label=["Safe"], stdout=out)
        text = out.getvalue()
        self.assertNotIn("zebra", text)
        self.assertIn("nothing 1", text)
        self.assertIn("failed 1", text)
        self.assertIn("cannot settle the catch condition", text)

    def test_a_case_that_raises_is_one_failed_row(self):
        with mock.patch.object(m, "from_case", side_effect=ValueError("zebra")):
            got = m.case_row(mock.Mock(), "Safe", ask=None)
        self.assertEqual((got.outcome, got.error), (None, "ValueError"))

    def test_a_case_without_the_classifier_is_incomplete(self):
        msg = mock.Mock(msg=object(), headers_cut=False)
        with mock.patch.object(m, "from_case", return_value=msg), \
                mock.patch.object(m, "state_from_message", return_value=({"body": "x"}, False)), \
                mock.patch.object(m.CaseVerdict, "objects") as verdicts:
            verdicts.filter.return_value.order_by.return_value.last.return_value = mock.Mock(results="Safe")
            got = m.case_row(mock.Mock(results_ai="Inconclusive"), "Safe", ask=None)
        self.assertEqual(got.outcome, "incomplete")
```

- [ ] **Step 2: Run** `$T = workflows.tests.test_double_check_measure`, expect `ImportError`.
- [ ] **Step 3: Implement the command,** following `workflow_compare.py`: the same argument checks, and `logging.disable` plus ignored warnings around the run so a hostile mail is not quoted. Errors are stored as the exception's type name. Rates use `measure._rate`.
- [ ] **Step 4: Run both test modules and** `workflows`, expect OK.
- [ ] **Step 5: Document** the command under the section from Task 4. **Commit** `feat(workflows): measure the double-check rule`

## After part 1

Run the measurement on a database that holds analyst-verdicted mail cases; that run decides whether part 2 is written. Mail directories alone can show how often safe mail would be challenged, not the catch condition. A container reaches a host Ollama with `--add-host=host.docker.internal:host-gateway` and `--url http://host.docker.internal:11434`, and needs a network for it.
