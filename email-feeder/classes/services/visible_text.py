"""The text of a mail as a person sees it, and the hidden text that is not.

Phishing hides content from the reader and shows it to scanners and models: CSS-hidden blocks, HTML comments,
zero-width and Unicode "tag" characters. Text taken from the HTML with a plain ``get_text()`` keeps all of it, so a
classifier or a language model reads something the reporter never saw, and hidden text can address the model directly.

This is the feeder's copy of the parser in ``Suspicious/Suspicious/common/visible_text.py`` (the feeder has its own image
and cannot import the backend). When you change one, change the other: both have the same tests. The backend module also
holds the AI-directed-text detector, which the feeder does not need.
"""
from __future__ import annotations

import html.parser
import re
from collections import Counter
from dataclasses import dataclass

# Zero-width and bidi controls, soft hyphen, Unicode tag characters (E0000-E007F) and variation selectors.
_INVISIBLE = re.compile(
    "(?:[\u00ad\u034f\u061c\u180e\ufeff]"  # soft hyphen, combining grapheme joiner, Arabic letter mark, Mongolian vowel separator, BOM
    "|[\u200b-\u200f]|[\u202a-\u202e]|[\u2060-\u2064]|[\u2066-\u206f]"  # zero-width, bidi and invisible operators
    "|[\ufe00-\ufe0f]|[\U000e0100-\U000e01ef]"  # variation selectors
    "|[\U000e0000-\U000e007f])"  # Unicode tag characters
)
_SKIP_TAGS = frozenset({"script", "style", "head", "title", "template"})
_HEAD_TAGS = frozenset({"base", "link", "meta", "noframes", "noscript", "script", "style", "template", "title"})
_VOID = frozenset({"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"})
_BLOCK = frozenset({"address", "article", "blockquote", "br", "dd", "div", "dt", "footer", "h1", "h2", "h3", "h4", "h5",
                    "h6", "header", "hr", "li", "ol", "p", "pre", "section", "table", "td", "th", "tr", "ul"})
_HIDDEN_STYLE = re.compile(
    r"display:none|visibility:hidden|mso-hide:all|font-size:0(?![.\d])|opacity:0(?![.\d])|text-indent:-\d{3,}"
    r"|(?:left|top):-\d{4,}"
)
_NO_SIZE = re.compile(r"(?:height|width):0(?![.\d%])")  # hides only with overflow:hidden; one pattern for both is quadratic

# the two comments around content a conditional comment leaves visible: <!--[if !mso]><!--> (also written <!-- --> or
# <!----> at its end) and <!--<![endif]-->
_MARKER = re.compile(r"\[if [^\]]*\]>\s*<!(?:--)?|<!\[endif\]")


def _is_conditional(comment: str) -> bool:
    """An Outlook conditional comment: markup for one mail program."""
    body = comment.rstrip()
    return bool(body.startswith("[if") and body.endswith("<![endif]") or _MARKER.fullmatch(body))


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
    return bool(_HIDDEN_STYLE.search(style) or ("overflow:hidden" in style and _NO_SIZE.search(style)))


class _Collector(html.parser.HTMLParser):
    def __init__(self, skip_conditional: bool = False) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_conditional = skip_conditional
        self.visible: list[str] = []
        self.hidden: list[str] = []
        self._stack: list[tuple[str, bool]] = []  # (tag, hidden or skipped)
        self._open: Counter[str] = Counter()  # open tags by name: no handler walks a deep stack

    def _off(self) -> bool:
        return bool(self._stack and self._stack[-1][1])

    def handle_starttag(self, tag, attrs):
        # what a template or a title holds is not the body
        if self._open["head"] and tag not in _HEAD_TAGS and not (self._open["template"] or self._open["title"]):
            self.handle_endtag("head")  # a browser ends an unclosed head here; the text after it is read
        if tag in _VOID:
            if tag in _BLOCK and not self._off():
                self.visible.append("\n")
            return
        self._stack.append((tag, self._off() or tag in _SKIP_TAGS or _is_hidden(attrs)))
        self._open[tag] += 1
        if tag in _BLOCK and not self._off():
            self.visible.append("\n")

    def handle_startendtag(self, tag, attrs):
        if tag in _BLOCK and not self._off():
            self.visible.append("\n")

    def handle_endtag(self, tag):
        if tag == "head" and self._open["template"]:
            return  # it ends nothing there: what the template holds stays out
        if self._open[tag]:
            while True:
                closed = self._stack.pop()[0]
                self._open[closed] -= 1
                if closed == tag:
                    break
        if tag in _BLOCK and not self._off():
            self.visible.append("\n")

    def handle_data(self, data):
        if self._stack and self._stack[-1][0] == "head" and data.strip(" \t\r\n\f"):
            self.handle_endtag("head")  # text cannot be in a head: a browser shows it
        if not self._stack or not self._stack[-1][1]:
            self.visible.append(data)
        elif not any(self._open[t] for t in _SKIP_TAGS):
            self.hidden.append(data)

    def handle_comment(self, data):
        if not (self._skip_conditional and _is_conditional(data)):
            self.hidden.append(data)


def _tidy(parts: list[str]) -> str:
    text, _ = strip_invisible("".join(parts))
    lines = (" ".join(line.replace("\xa0", " ").split()) for line in text.split("\n"))
    return "\n".join(line for line in lines if line)


def html_to_visible(html_text: str, skip_conditional: bool = False) -> VisibleText:
    """The visible and the hidden text of an HTML document. Never raises: unparseable input is returned as empty.

    ``skip_conditional`` leaves Outlook conditional comments out of the hidden text."""
    try:
        collector = _Collector(skip_conditional)
        collector.feed(html_text or "")
        collector.close()
    except Exception:  # noqa: BLE001 -- hostile markup must not stop the mail from being read
        return VisibleText("", "", 0)
    n = sum(strip_invisible("".join(p))[1] for p in (collector.visible, collector.hidden))
    return VisibleText(_tidy(collector.visible), _tidy(collector.hidden), n)
