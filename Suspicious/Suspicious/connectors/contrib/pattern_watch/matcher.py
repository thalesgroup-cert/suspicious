"""Match the SOC's watch rules against the text of a case. Pure functions plus the case-text gatherer."""
from __future__ import annotations

import logging
import os
import re

import regex  # the stdlib re cannot be interrupted; regex can stop a search after a time limit

from settings.models import WATCH_FIELDS

MAX_TEXT = 100_000  # characters matched per text; a long mail body is cut, not skipped
MAX_PATTERN = 500
SEARCH_TIMEOUT = 0.5  # seconds per search; a pattern that backtracks past it counts as no match
log = logging.getLogger(__name__)
# A group holding a quantifier that is itself quantified, e.g. (a+)+ or (.*)*: the classic catastrophic backtracking shape.
_NESTED = re.compile(r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)\s*[+*{]")


def validate_rule(pattern: str, is_regex: bool, fields) -> str | None:
    """Reason a rule cannot be saved, or None. The cap and the nested-quantifier check are a guard, not a proof:
    patterns come from Admin and CERT only; the real protection is SEARCH_TIMEOUT in ``match_rule``."""
    if not (pattern or "").strip():
        return "The pattern is empty."
    if len(pattern) > MAX_PATTERN:
        return f"The pattern is longer than {MAX_PATTERN} characters."
    bad = [f for f in (fields or []) if f not in WATCH_FIELDS]
    if bad:
        return f"Unknown field(s): {', '.join(map(str, bad))}. Choose from {', '.join(WATCH_FIELDS)}."
    if is_regex:
        try:
            regex.compile(pattern)
        except regex.error as exc:
            return f"Not a valid regular expression ({exc.msg}, position {exc.pos})."
        if _NESTED.search(pattern):
            return "This pattern nests a repeat inside a repeat, which can hang the matcher. Rewrite it."
    return None


def _compile(pattern: str, is_regex: bool):
    return regex.compile(pattern if is_regex else regex.escape(pattern), regex.IGNORECASE)


def _excerpt(text: str, m: regex.Match) -> str:
    start, end = max(0, m.start() - 40), min(len(text), m.end() + 40)
    return " ".join(text[start:end].split())[:200]


def match_rule(rule, texts: dict[str, list[str]]) -> tuple[str, str] | None:
    """(field, excerpt) of the first match of ``rule`` in ``texts`` ({field: [text, ...]}), or None."""
    rx = _compile(rule.pattern, rule.is_regex)
    for field in (rule.fields or WATCH_FIELDS):
        for text in texts.get(field, ()):
            text = (text or "")[:MAX_TEXT]
            try:
                m = rx.search(text, timeout=SEARCH_TIMEOUT)
            except TimeoutError:
                log.warning("watch rule %r timed out on a %s text and was skipped", getattr(rule, "name", "?"), field)
                continue
            if m:
                return field, _excerpt(text, m)
    return None


def case_texts(case) -> dict[str, list[str]]:
    """The searchable text of a case, by field."""
    out: dict[str, list[str]] = {f: [] for f in WATCH_FIELDS}
    mail = getattr(getattr(case, "fileOrMail", None), "mail", None)
    if mail is not None:
        out["subject"].append(mail.subject or "")
        out["sender"].append(mail.mail_from or "")
        body = getattr(mail, "mail_body", None)
        if body is not None:
            out["body"].append(body.body_value or "")
        for art in mail.mail_artifacts.select_related("artifactIsUrl__url").all():
            link = getattr(art, "artifactIsUrl", None)
            if link is not None and getattr(link, "url", None):
                out["url"].append(link.url.address or "")
        for att in mail.mail_attachments.select_related("file").all():
            path = getattr(att.file, "file_path", None)
            if path:
                out["attachment"].append(os.path.basename(str(path)))
    ioc = getattr(case, "nonFileIocs", None)
    if ioc is not None and getattr(ioc, "url", None):
        out["url"].append(ioc.url.address or "")
    group = getattr(case, "observable_group", None)
    if group is not None:
        for art in group.artifacts.select_related("url").all():
            if art.url_id:
                out["url"].append(art.url.address or "")
    return out
