"""Read the history a reply carries: where the new text ends, and who took part in the quoted conversation.

Used by the mail consistency checks (thread and Reply-To look-alikes, fake history). English, French, Italian and Spanish:
the labels a mail client prints in a pasted header block ("De :", "Envoyé :", "Da:", "Inviato:", "Enviado el:"), the line
that introduces a quote ("a écrit :", "ha scritto:", "escribió:") and the markers of an original or forwarded message.

Everything is matched on a copy of the text in which accented letters are replaced by their base letter one for one, so
offsets in the copy are offsets in the original. Every pattern is bounded and the text is cut at ``MAX_CHARS``: a hostile
mail costs a fixed amount of work. Nothing here raises on odd input; no history found means an empty ``History``.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

from common.visible_text import html_to_visible

MAX_CHARS = 200_000
MAX_PARTICIPANTS = 50
_GAP = 600  # most characters between two labels of one header block (a long To list wraps)
_VALUE_CAP = 1500

# A label is only a label when it starts with a capital: "Voici la liste de:" is prose, "De :" is a header.
_LABELS = {
    "from": ("From", "De", "Da", "Von"),
    "date": ("Sent", "Date", "Envoye le", "Envoye", "Inviato il", "Inviato", "Data", "Enviado el", "Enviado", "Fecha"),
    "to": ("To", "A", "Para"),
    "cc": ("Cc", "CC", "Copie", "Copia"),
    "subject": ("Subject", "Objet", "Oggetto", "Asunto"),
}
_KIND = {label: kind for kind, labels in _LABELS.items() for label in labels}
_LABEL_RX = re.compile(
    r"(?<![\w@./-])(" + "|".join(sorted((re.escape(x) for x in _KIND), key=len, reverse=True)) + r")[ ]{0,2}:[ ]*"
)

_WROTE_RX = [re.compile(rx) for rx in (
    r"^\s*on\b.{3,300}?\bwrote\s*:\s*$",
    r"^\s*le\b.{3,300}?\ba ecrit\s*:\s*$",
    r"^\s*(?:il|in data)\b.{3,300}?\bha scritto\s*:\s*$",
    r"^\s*el\b.{3,300}?\bescribio\s*:\s*$",
)]
_SEPARATOR_RX = re.compile(
    r"^\s*-{3,}\s*(?:original message|message d.?origine|messaggio originale|mensaje original)\s*-{3,}\s*$")
_FORWARD_RX = re.compile(
    r"^\s*(?:-{3,}\s*(?:forwarded message|message transfere|messaggio inoltrato|mensaje reenviado)\s*-{3,}"
    r"|begin forwarded message\s*:)\s*$")
_RULE_RX = re.compile(r"^\s*_{10,}\s*$")
_ADDRESS_RX = re.compile(r"[A-Za-z0-9._%+'\-]{1,64}@[A-Za-z0-9.\-]{1,253}\.[A-Za-z]{2,24}")
_NAME_STOP = {"at", "a", "las", "alle", "ore", "le", "on", "il", "giorno", "el", "de", "di", "am", "pm", "um", "den"}


@dataclass(frozen=True)
class Participant:
    name: str
    address: str  # lower case
    role: str  # from | to | cc | author (the person a "wrote" line names)


@dataclass(frozen=True)
class History:
    current: str  # what the sender wrote now: the text before the first sign of history
    quoted: str  # the rest
    participants: tuple  # Participant, in order of appearance, no repeats
    markers: tuple  # which signs were found: wrote, header_block, separator, forward, quote_marks
    header_kinds: frozenset  # label kinds seen in pasted header blocks: from, date, to, cc, subject

    @property
    def has_history(self) -> bool:
        return bool(self.markers)


_EMPTY = History("", "", (), (), frozenset())


def _fold_char(c: str) -> str:
    if c.isascii():
        return c
    first = unicodedata.normalize("NFKD", c)[:1]
    return first if first.isascii() and first.isalpha() else c


def _fold(text: str) -> str:
    return "".join(map(_fold_char, text))


def _clean(text: str) -> str:
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return re.sub(r"[    ]", " ", text)


def _people(value: str, role: str) -> list[Participant]:
    """The people named in one header value: ``Name <a@b>``, ``"Last, First" <a@b>``, ``Name [mailto:a@b]``, ``a@b``."""
    value = value[:_VALUE_CAP]
    found, previous_end = [], 0
    for m in _ADDRESS_RX.finditer(value):
        before = value[previous_end:m.start()]
        quoted = re.search(r'"([^"]{1,80})"\s*[<\[(]?\s*(?:mailto:)?$', before)
        if quoted:
            name = quoted.group(1)
        else:
            name = re.split(r"[;,]", before)[-1]
            name = re.sub(r"(?i)mailto:|[<>\[\]()\"]", " ", name)
        name = " ".join(name.split())
        found.append(Participant("" if "@" in name or len(name) > 80 else name, m.group(0).lower(), role))
        previous_end = m.end()
    return found


def _author(line: str) -> list[Participant]:
    """The person a "wrote" line names: the words right before the address, up to a time or a connective."""
    out = []
    for m in _ADDRESS_RX.finditer(line):
        words = re.sub(r"[<>\[\]()\"]", " ", line[:m.start()]).split()
        name = []
        for w in reversed(words[-8:]):
            bare = w.strip(",.")
            if not bare or any(ch.isdigit() for ch in bare) or bare.lower() in _NAME_STOP or not re.fullmatch(r"[^\W\d_][\w'’.-]*", bare):
                break
            name.append(bare)
            if len(name) == 4:
                break
        out.append(Participant(" ".join(reversed(name)), m.group(0).lower(), "author"))
    return out


def _blocks(folded: str):
    """Pasted header blocks: groups of labels close together that include a sender and at least three kinds in all.
    Yields (start, end, kinds, [(kind, value)])."""
    matches = [(m.start(), m.end(), _KIND[m.group(1)]) for m in _LABEL_RX.finditer(folded)]
    i = 0
    while i < len(matches):
        j = i
        while j + 1 < len(matches) and matches[j + 1][0] - matches[j][1] <= _GAP:
            j += 1
        group = matches[i:j + 1]
        kinds = {k for _, _, k in group}
        if len(kinds) >= 3 and "from" in kinds:
            values = []
            for n, (_, end, kind) in enumerate(group):
                if n + 1 < len(group):
                    stop = group[n + 1][0]
                else:
                    rest = folded[end:end + _VALUE_CAP]
                    cut = re.search(r"\n\s*\n", rest) if kind in ("from", "to", "cc") else re.search(r"\n", rest)
                    stop = end + (cut.start() if cut else len(rest))
                values.append((kind, end, folded[end:stop]))
            start = group[0][0]
            line_start = folded.rfind("\n", 0, start) + 1
            if not folded[line_start:start].strip():
                start = line_start
            yield start, values[-1][1] + len(values[-1][2]), kinds, values
        i = j + 1


def parse_history(text) -> History:
    text = _clean(text or "")[:MAX_CHARS]
    if not text.strip():
        return _EMPTY
    folded = _fold(text)
    lines, offsets, pos = folded.split("\n"), [], 0
    for line in lines:
        offsets.append(pos)
        pos += len(line) + 1

    markers: dict[str, int] = {}
    people: list[Participant] = []

    def mark(kind: str, at: int) -> None:
        markers[kind] = min(markers.get(kind, at), at)

    run = 0
    for i, line in enumerate(lines):
        low = line.lower()
        quote_line = low.lstrip().startswith(">")
        run = run + 1 if quote_line else 0
        if run == 2:
            mark("quote_marks", offsets[i - 1])
        if len(line) > 400:
            continue
        if _SEPARATOR_RX.match(low):
            mark("separator", offsets[i])
        elif _FORWARD_RX.match(low):
            mark("forward", offsets[i])
        for span in (1, 2):
            if i + span > len(lines):
                break
            candidate = " ".join(x.strip() for x in lines[i:i + span]).lower()
            if len(candidate) <= 400 and any(rx.match(candidate) for rx in _WROTE_RX):
                mark("wrote", offsets[i])
                people += _author(" ".join(text[offsets[i]:offsets[i + span - 1] + len(lines[i + span - 1])].split()))
                break

    kinds: set[str] = set()
    block_starts = []
    for start, _, block_kinds, values in _blocks(folded):
        mark("header_block", start)
        block_starts.append(start)
        kinds |= block_kinds
        for kind, value_start, value in values:
            if kind in ("from", "to", "cc"):
                people += _people(text[value_start:value_start + len(value)], kind)
    for i, line in enumerate(lines):  # a rule of underscores is a separator only when a header block follows it
        if len(line) <= 400 and _RULE_RX.match(line) and any(0 <= s - (offsets[i] + len(line)) <= 200 for s in block_starts):
            mark("separator", offsets[i])

    if not markers:
        return History(text.strip(), "", (), (), frozenset())
    cut = min(markers.values())
    unique, seen = [], set()
    for p in people:
        if (p.address, p.role) not in seen and len(unique) < MAX_PARTICIPANTS:
            seen.add((p.address, p.role))
            unique.append(p)
    return History(text[:cut].rstrip(), text[cut:], tuple(unique), tuple(sorted(markers, key=markers.get)), frozenset(kinds))


MAX_BODY_CHARS = 2_000_000  # the same cap as the workflows' body checks: no check reads more of a body


def _decode(part) -> str:
    try:
        if hasattr(part, "get_content"):
            return part.get_content()[:MAX_BODY_CHARS]
        payload = part.get_payload(decode=True) or b""
        return payload.decode(part.get_content_charset() or "utf-8", errors="replace")[:MAX_BODY_CHARS]
    except Exception:  # noqa: BLE001 -- an odd charset must not stop the mail from being read
        return ""


def history_of(msg) -> History:
    """The history of a message object (either email policy): the plain part if there is one, else the HTML as a person sees it."""
    plain = html = None
    for part in msg.walk():
        if part.is_multipart() or part.get_content_disposition() == "attachment":
            continue
        kind = part.get_content_type()
        if kind == "text/plain" and plain is None:
            plain = _decode(part)
        elif kind == "text/html" and html is None:
            html = _decode(part)
    if plain and plain.strip():
        return parse_history(plain)
    return parse_history(html_to_visible(html).visible) if html else _EMPTY
