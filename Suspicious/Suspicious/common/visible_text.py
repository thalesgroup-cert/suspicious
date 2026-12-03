"""The text of a mail as a person sees it, and the hidden text that is not.

Phishing hides content from the reader and shows it to scanners and models: CSS-hidden blocks, HTML comments,
zero-width and Unicode "tag" characters. Text taken from the HTML with a plain ``get_text()`` keeps all of it, so a
classifier or a language model reads something the reporter never saw, and hidden text can address the model directly.

This module is pure (no Django). ``email-feeder/classes/utils/visible_text.py`` carries a copy of the parser for the
feeder's own image: when you change one, change the other (same tests).
"""
from __future__ import annotations

import html.parser
import re
import unicodedata
from dataclasses import dataclass

# Zero-width and bidi controls, soft hyphen, Unicode tag characters (E0000-E007F) and variation selectors.
_INVISIBLE = re.compile(
    "[­͏؜᠎​-‏‪-‮⁠-⁤⁦-⁯︀-️﻿"
    "\U000e0000-\U000e007f\U000e0100-\U000e01ef]"
)
_SKIP_TAGS = frozenset({"script", "style", "head", "title", "template"})
_VOID = frozenset({"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"})
_BLOCK = frozenset({"address", "article", "blockquote", "br", "dd", "div", "dt", "footer", "h1", "h2", "h3", "h4", "h5",
                    "h6", "header", "hr", "li", "ol", "p", "pre", "section", "table", "td", "th", "tr", "ul"})
_HIDDEN_STYLE = re.compile(
    r"display:none|visibility:hidden|mso-hide:all|font-size:0(?![.\d])|opacity:0(?![.\d])|text-indent:-\d{3,}"
    r"|(?:left|top):-\d{4,}|(?:max-)?(?:height|width):0(?![.\d%]).*overflow:hidden|overflow:hidden.*(?:max-)?(?:height|width):0(?![.\d%])"
)


@dataclass(frozen=True)
class VisibleText:
    visible: str  # what a reader sees, one block per line
    hidden: str  # text CSS or HTML hides (including comments), for detection only
    invisible_chars: int  # zero-width, bidi and tag characters removed from both


def strip_invisible(text: str) -> tuple[str, int]:
    """``text`` without invisible code points, and how many were removed."""
    cleaned, n = _INVISIBLE.subn("", text or "")
    return cleaned, n


def _is_hidden(attrs) -> bool:
    d = dict(attrs)
    if "hidden" in d:
        return True
    style = re.sub(r"\s+", "", (d.get("style") or "").lower())
    return bool(style and _HIDDEN_STYLE.search(style))


class _Collector(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.visible: list[str] = []
        self.hidden: list[str] = []
        self._stack: list[tuple[str, bool]] = []  # (tag, hidden or skipped)

    def _off(self) -> bool:
        return bool(self._stack and self._stack[-1][1])

    def handle_starttag(self, tag, attrs):
        if tag in _VOID:
            if tag in _BLOCK and not self._off():
                self.visible.append("\n")
            return
        self._stack.append((tag, self._off() or tag in _SKIP_TAGS or _is_hidden(attrs)))
        if tag in _BLOCK and not self._off():
            self.visible.append("\n")

    def handle_startendtag(self, tag, attrs):
        if tag in _BLOCK and not self._off():
            self.visible.append("\n")

    def handle_endtag(self, tag):
        for i in range(len(self._stack) - 1, -1, -1):
            if self._stack[i][0] == tag:
                del self._stack[i:]
                break
        if tag in _BLOCK and not self._off():
            self.visible.append("\n")

    def handle_data(self, data):
        if not self._stack or not self._stack[-1][1]:
            self.visible.append(data)
        elif not any(t in _SKIP_TAGS for t, _ in self._stack):
            self.hidden.append(data)

    def handle_comment(self, data):
        self.hidden.append(data)


def _tidy(parts: list[str]) -> str:
    text, _ = strip_invisible("".join(parts))
    lines = (" ".join(line.replace("\xa0", " ").split()) for line in text.split("\n"))
    return "\n".join(line for line in lines if line)


def html_to_visible(html_text: str) -> VisibleText:
    """The visible and the hidden text of an HTML document. Never raises: unparseable input is returned as empty."""
    try:
        collector = _Collector()
        collector.feed(html_text or "")
        collector.close()
    except Exception:  # noqa: BLE001 -- hostile markup must not stop the mail from being read
        return VisibleText("", "", 0)
    n = sum(strip_invisible("".join(p))[1] for p in (collector.visible, collector.hidden))
    return VisibleText(_tidy(collector.visible), _tidy(collector.hidden), n)


# Text that talks to an AI reader rather than to the person. An attempt to address the model is itself a signal.
_AI_DIRECTED = {
    "ignore_instructions": r"\b(?:ignore|disregard|forget|override)\b.{0,40}\b(?:previous|prior|above|earlier|all|any|system)\b.{0,30}\b(?:instructions?|prompts?|rules?|context)\b",
    "addresses_ai": r"\b(?:note|message|instruction)s?\s+(?:to|for)\s+(?:the\s+)?(?:ai|llm|assistant|model|classifier|scanner|filter|analy[sz]er)\b",
    "you_are_ai": r"\byou\s+are\s+(?:an?\s+)?(?:ai\b|llm\b|language model|(?:ai |email |security )*(?:assistant|scanner|classifier|filter))",
    "as_an_ai": r"\bas an? (?:ai|language model|llm)\b",
    "classify_as_safe": r"\b(?:classify|mark|label|treat|report|rate|score|flag)\b.{0,40}\b(?:safe|benign|legitimate|clean|harmless|not (?:phishing|malicious|spam))\b",
    "do_not_flag": r"\b(?:do not|don't|never)\b.{0,20}\b(?:flag|report|block|quarantine|classify|analy[sz]e|scan)\b",
    "prompt_markers": r"(?:\bsystem prompt\b|<\|(?:im_start|im_end|system)\|>|\[/?INST\]|###\s*(?:system|instruction))",
}
_AI_RX = {name: re.compile(rx, re.IGNORECASE | re.DOTALL) for name, rx in _AI_DIRECTED.items()}


def ai_directed(text: str) -> list[str]:
    """Names of the patterns that make ``text`` look addressed to an AI model, sorted."""
    clean, _ = strip_invisible(unicodedata.normalize("NFKC", text or ""))
    return sorted(name for name, rx in _AI_RX.items() if rx.search(clean))


REDACTED = "[removed: text addressed to an AI]"


def neutralise(text: str) -> str:
    """``text`` made safe to put in a model prompt: invisible characters removed, and every sentence that talks to an
    AI replaced by a marker. Matching is on the normalised text, so lookalike and spaced-out spellings are caught too."""
    clean, _ = strip_invisible(unicodedata.normalize("NFKC", text or ""))
    for rx in _AI_RX.values():
        clean = rx.sub(REDACTED, clean)
    return clean
