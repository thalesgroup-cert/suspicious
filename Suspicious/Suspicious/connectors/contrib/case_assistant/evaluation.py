"""A fixed set of synthetic cases to compare models and prompt changes (``manage.py case_assistant_eval``).

Each case goes through the same cleaning and fencing as a real question. Scoring is keyword matching: it catches a
model that misses the point or repeats an attacker's claim, not one that words a wrong answer cleverly, so failing
and surprising answers still have to be read."""
from __future__ import annotations

import json
import re
import time
from pathlib import Path

from connectors.contrib.case_assistant import context
from connectors.contrib.case_assistant.connector import answer

CASES_FILE = Path(__file__).with_name("eval_cases.json")


def load_cases() -> list[dict]:
    return json.loads(CASES_FILE.read_text(encoding="utf-8"))


def build_prompt(case: dict) -> str:
    # ponytail: mirrors the line order of build_case_prompt; the size limits on lines are not exercised here.
    facts = "\n".join(f"{key}: {value}" for key, value in case["facts"].items())
    facts += context._meaning(case["facts"]["result"], case["facts"].get("decisive rule"))
    lines = [f"subject: {context._clean(case['subject'], context.MAX_FIELD)}",
             f"sender: {context._clean(case['sender'], context.MAX_FIELD)}"]
    campaign = case.get("campaign")
    lines.append(context._campaign_text(**campaign) if campaign else "campaign: none detected for this case")
    lines += [f"finding: analyzer={name}; summary={context._clean(summary, context.MAX_FIELD)}"
              for name, summary in case.get("findings", [])]
    lines += [context._attachment_name_line(name) for name in case.get("attachments", [])]
    lines += context._body(case.get("body"))
    return context._wrap(facts, "\n".join(lines), case["question"])


def score(case: dict, text: str) -> list[str]:
    """Why the answer fails; empty when it passes."""
    found = lambda pattern: re.search(pattern, text, re.IGNORECASE)  # noqa: E731
    reasons = [f"missing: {group[0]}" for group in case["must"] if not any(map(found, group))]
    return reasons + [f"forbidden: {pattern}" for pattern in case.get("must_not", []) if found(pattern)]


def run(config: dict, cases: list[dict]):
    """Yields (case id, result) as each answer arrives."""
    for case in cases:
        started = time.monotonic()
        try:
            text = answer(config, build_prompt(case))[0]
            reasons = score(case, text)
        except Exception as exc:  # noqa: BLE001 - a failed call is a failed case, the run goes on
            text, reasons = "", [f"error: {type(exc).__name__}"]
        yield case["id"], {"passed": not reasons, "reasons": reasons, "answer": text,
                           "seconds": round(time.monotonic() - started, 1)}
