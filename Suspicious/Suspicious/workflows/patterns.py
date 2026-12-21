"""The text pattern check: a pattern a person wrote, looked for in one part of the mail.

The pattern is data typed by a person and the text is the mail's: the search runs under a time limit so that a pattern
that backtracks for ever cannot hold a worker, and nothing of the text is ever put in a result.
"""
from __future__ import annotations

import regex

from common.visible_text import html_to_visible

KEY = "base.regex"
FIELDS = ("subject", "sender", "body", "headers", "links")
MAX_PATTERN = 200  # characters
MAX_TEXT = 200_000  # characters of each text that are searched
MAX_EXCERPT = 80  # characters of the matched text a try shows
TIMEOUT_S = 1.0  # for each text searched
_FLAGS = regex.IGNORECASE | regex.MULTILINE


def problem(block: dict) -> str | None:
    """What is wrong with the settings of a pattern block, or None."""
    if block.get("field") not in FIELDS:
        return f"Pick the field to search: {', '.join(FIELDS)}."
    pattern = block.get("pattern")
    if not isinstance(pattern, str) or not pattern:
        return "The pattern is empty."
    if len(pattern) > MAX_PATTERN:
        return f"The pattern is longer than {MAX_PATTERN} characters."
    try:
        regex.compile(pattern, _FLAGS)
    except regex.error as exc:
        return f"The pattern is not valid: {str(exc)[:80]}."
    return None


def texts(m, field: str) -> list[str]:
    """The text of one part of the mail, each cut to MAX_TEXT characters."""
    from . import material as mat  # the material module imports the checks that import this one
    msg = m.msg
    if field == "subject":
        found = [str(s) for s in msg.get_all("Subject", [])]
    elif field == "sender":
        found = [str(s) for s in msg.get_all("From", [])]
    elif field == "headers":
        found = ["\n".join(f"{k}: {v}" for k, v in msg.items())]
    elif field == "body":
        html, plain, _ = mat.bodies(msg)
        found = [html_to_visible(p).visible for p in html] + plain
    else:
        found = [mat.value(i) for i in m.items if i.type == "link"]
    return [t[:MAX_TEXT] for t in found]


def run(m, block: dict):
    """Whether the pattern is found in the chosen part: ``matched``. A pattern that is bad or too slow fails the check."""
    from . import material as mat
    from .checks import DONE, FAILED, CheckResult
    if m.msg is None:
        return [CheckResult(FAILED, detail=m.error or "the mail could not be read")]
    if problem(block):
        return [CheckResult(FAILED, detail="the pattern is not valid")]
    try:
        hit = next((h for t in texts(m, block["field"]) if (h := regex.search(block["pattern"], t, _FLAGS, timeout=TIMEOUT_S))), None)
    except TimeoutError:
        return [CheckResult(FAILED, detail="the pattern took too long")]
    found = hit is not None
    detail = "found" if found else "not found"
    # not a link: its query can carry a token, which the run leaves out of an item label on purpose
    if hit and m.show_matches and block["field"] != "links" and (shown := "".join(c for c in hit.group(0) if c.isprintable())):
        detail = f'found: "{shown[:MAX_EXCERPT]}{"…" if len(shown) > MAX_EXCERPT else ""}"'
    results = [CheckResult(DONE, outputs={"matched": found}, detail=detail)]
    # what it read of the mail was cut: not a clean answer
    return results + [CheckResult(FAILED, detail=mat.HEADERS_CUT)] if m.headers_cut else results
