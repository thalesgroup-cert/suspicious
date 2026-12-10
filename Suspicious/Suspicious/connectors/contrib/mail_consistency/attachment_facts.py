"""Checks I, J and K of the mail-consistency design: what the sender's own text says about the attachments, against the
attachments. Recording only, like the rest of the connector.

I  the text says something is attached and nothing is (or only a signature image, or a file with another name than the one
   the text gives);
J  the text says "the attached PDF" (or invoice, Word document, spreadsheet) and the real type, read from the content, is a
   program, a disk image, a page, a script or an archive;
K  a file name repeats the password the text gives, or carries the recipient's name from an outside sender.

Only the sender's current text counts: quoted history, a signature and a banner such as "do not open attachments" are not
claims, and neither is a sentence that denies it ("no attachment this time"). Double extensions, a real type that differs from
the name and right-to-left controls are ``attachment_checks``' job and are not repeated here. English, French, Italian and
Spanish, accents folded."""
from __future__ import annotations

import re
from email.utils import getaddresses

from connectors.contrib.attachment_checks.checks import MAX_ATTACHMENT_BYTES, _shown, attachments, sniff

from . import thread
from .checks import Fact

MAX_TEXT = 20_000
GROUP = "attachment"

_IMAGES = frozenset({"png", "jpeg", "gif"})
_OFFICE_EXT = frozenset({"docx", "xlsx", "pptx", "docm", "xlsm", "odt", "ods"})


def real_type(data: bytes) -> str:
    """The type of an attachment from its content. The one place a better detector (Magika, measured on real attachments
    first) can replace the signature list."""
    return sniff(data)


# --- what the text claims -------------------------------------------------------------------------------------------
_CLAIMS = [re.compile(rx) for rx in (
    r"\b(?:please|kindly|pls)\s+(?:find|see|check|review|open|refer\s+to)\s+(?:the\s+|my\s+|our\s+)?(?:attached|enclosed|attachment\b)",
    r"\b(?:find|see)\s+(?:attached|enclosed)\b",
    r"\b(?:i|we)(?:'ve|\s+have|\s+am|\s+are)?\s+(?:attached|attaching|enclosed|enclosing)\b",
    r"\b(?:the|my|our|your)\s+attached\b",
    r"\battached\s+(?:is|are|you\s+will\s+find|herewith)\b",
    r"(?:^|[.!?\n]\s*)attached\b",
    r"\bsee\s+(?:the\s+)?attachment\b",
    r"\bci[-\s]?joint(?:e|es|s)?\b",
    r"\ben\s+pieces?\s+jointes?\b",
    r"\bin\s+allegato\b", r"\bsi\s+allega\b", r"\b(?:ti|vi)?\s*allego\b", r"\ballegat[oaie]\b",
    r"\badjunt[oa]s?\b",
)]
_DENIALS = re.compile("|".join((
    r"\b(?:no|not|without|nothing|never)\s+(?:\w+\s+){0,2}?(?:attach\w*|enclos\w*)",
    r"\b(?:attach\w*|enclos\w*)\s+(?:is\s+)?(?:missing|forgotten)",
    r"\b(?:forgot|forgotten|missed|failed)\s+to\s+attach",
    r"\bsans\s+(?:\w+\s+){0,2}?(?:ci[-\s]?joint\w*|pieces?\s+jointes?)", r"\b(?:pas\s+de|aucune?)\s+pieces?\s+jointes?",
    r"\bsenza\s+allegat\w+", r"\bnessun\s+allegat\w+",
    r"\bsin\s+adjunt\w+", r"\bningun\s+adjunt\w+",
)))
_SIGNATURE = re.compile(r"\n-- ?\n")
_SENTENCE = re.compile(r"(?<=[.!?])\s+|\n")

_KINDS = {
    "pdf": {"pdf"},
    "document": {"document", "doc", "docx", "word", "invoice", "facture", "fattura", "factura", "recibo", "receipt", "statement",
                 "releve", "contrat", "contract", "contratto", "contrato", "bill", "quote", "devis", "preventivo", "presupuesto",
                 "report", "rapport", "relazione", "informe", "form", "formulaire", "modulo", "formulario"},
    "sheet": {"excel", "xls", "xlsx", "spreadsheet", "tableur", "foglio", "hoja"},
}
_KIND_OF = {word: kind for kind, words in _KINDS.items() for word in words}
_TOKEN = re.compile(r"[a-z0-9]+")
_FILENAME = [re.compile(rx) for rx in (
    r"[\"'«“]([^\"'»”\n]{1,80}\.(?:pdf|docx?|xlsx?|pptx?|zip|rar|7z|html?|iso|csv|txt|rtf|odt|ods|xlsm|docm))[\"'»”]",
    r"(?<![\w/@.\-])([\w\-]+(?:\.[\w\-]+)*\.(?:pdf|docx?|xlsx?|pptx?|zip|rar|7z|html?|iso|csv|txt|rtf|odt|ods|xlsm|docm))\b",
)]
_PASSWORD = re.compile(
    r"\b(?:password|passcode|passwd|pwd|pass|mot\s+de\s+passe|mdp|parola\s+d['’]?ordine|parola\s+chiave|contrasena|clave)\b"
    r"\s*(?:(?:to\s+open|pour\s+ouvrir|per\s+aprire|para\s+abrir)\s*)?(?:is|est|es|e|:|=|-)?\s*[:=]?\s*[\"'«“]?([^\s\"'»”,;<>()]{4,32})")
_NOT_A_PASSWORD = frozenset({
    "below", "here", "above", "attached", "document", "protected", "required", "needed", "sent", "separately", "same", "usual",
    "ci-dessous", "ci-joint", "sotto", "abajo", "protege", "protegido", "protetto", "following", "next", "this", "that", "your",
})


def _names(text: str) -> list[str]:
    found: list[str] = []
    for rx in _FILENAME:
        found += [m.strip() for m in rx.findall(text)]
    return found[:10]


def _folded(text: str) -> str:
    return thread._fold(text).lower()


def _claim_sentences(current: str) -> list[str]:
    """The sentences of the sender's current text that say something is attached, minus a signature and any denial."""
    text = _SIGNATURE.split(_folded(current[:MAX_TEXT]), 1)[0]
    return [s for s in _SENTENCE.split(text) if any(rx.search(s) for rx in _CLAIMS) and not _DENIALS.search(s)]


def _claimed_kinds(sentences: list[str]) -> set[str]:
    kinds: set[str] = set()
    for sentence in sentences:
        for token in _TOKEN.findall(sentence):
            kind = _KIND_OF.get(token) or _KIND_OF.get(token[:-1])
            if kind:
                kinds.add(kind)
    return kinds


# --- the attachments --------------------------------------------------------------------------------------------------
def _files(msg) -> list[tuple[str, str, str]]:
    """(name as read, name folded, real type) of each attachment that can be read."""
    rows = []
    for part in attachments(msg):
        try:
            data = part.get_payload(decode=True) or b""
        except Exception:  # noqa: BLE001 -- a broken encoding in one part must not stop the others
            continue
        if len(data) > MAX_ATTACHMENT_BYTES:
            continue
        name = (part.get_filename() or "").strip()
        rows.append((name, _folded(name), real_type(data)))
    return rows


# What each real type is worth when the text said "PDF" or "document": something that runs, a disk image, a page, a script,
# or an archive that may hold the PDF.
_KIND_POINTS = {"exe": 8, "elf": 8, "lnk": 8, "iso": 8, "script": 8, "html": 6, "svg": 6, "zip": 4, "rar": 4, "7z": 4}
_OK_REAL = {"pdf": {"pdf"}, "document": {"pdf", "ole", "rtf", "text", "png", "jpeg", "gif"}, "sheet": {"ole", "text"}}


def _kind_fact(kinds: set[str], files) -> Fact | None:
    claimed = kinds & set(_OK_REAL)
    if not claimed or not files:
        return None
    ok = set().union(*(_OK_REAL[k] for k in claimed))
    worst = None
    for name, folded, real in files:
        ext = folded.rsplit(".", 1)[1] if "." in folded else ""
        if real in ok or (real == "zip" and ext in _OFFICE_EXT and claimed & {"document", "sheet"}):
            return None  # the kind the text names is there
        points = _KIND_POINTS.get(real, 0)
        if points and (worst is None or points > worst[0]):
            worst = (points, name, real)
    if worst is None:
        return None
    points, name, real = worst
    return Fact("attachment_kind_differs", GROUP, points,
                f"The text speaks of an attached {' or '.join(sorted(claimed))}, but {_shown(name) or 'the attachment'} is, by its content, a {real}.")


def _addresses(msg, *headers: str) -> list[str]:
    return [a.lower() for h in headers for _, a in getaddresses([str(v) for v in msg.get_all(h, [])]) if a]


def _squash(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text)


def _secret_facts(current: str, files) -> list[Fact]:
    text = _folded(current[:MAX_TEXT])
    names = [folded for _, folded, _ in files if folded]
    for token in dict.fromkeys(m.rstrip(".").lower() for m in _PASSWORD.findall(text)):
        if len(token) >= 4 and token not in _NOT_A_PASSWORD and any(token in n for n in names):
            return [Fact("filename_repeats_password", GROUP, 8,
                         "A file name holds the password the text gives for opening it, which a mail filter reads in the name.")]
    return []


def _recipient_facts(msg, files, own_domains) -> list[Fact]:
    sender = next(iter(_addresses(msg, "From")), "")
    own = {d.lower().lstrip("@") for d in own_domains or ()}
    if sender.rpartition("@")[2] in own:
        return []
    for address in _addresses(msg, "To", "Cc")[:10]:
        local = _folded(address.split("@")[0])
        parts = [p for p in re.split(r"[._\-+]", local) if len(p) >= 4]
        whole = _squash(local)
        for name, folded, _ in files:
            squashed = _squash(folded)
            if (len(whole) >= 6 and whole in squashed) or (len(parts) >= 2 and all(p in squashed for p in parts[:2])):
                return [Fact("filename_has_recipient", GROUP, 3, f"The file name {_shown(name)} holds the recipient's name, from an outside sender.")]
    return []


def attachment_facts(msg, history: thread.History, own_domains=()) -> list[Fact]:
    """Every fact of checks I, J and K for a message object (either email policy)."""
    if not _addresses(msg, "From"):
        return []
    files = _files(msg)
    facts: list[Fact] = []
    current = history.current or ""
    sentences = _claim_sentences(current)
    skip_claims = any(p.get_content_type() in ("text/calendar", "message/rfc822") for p in msg.walk())
    if sentences and not skip_claims:
        kinds = _claimed_kinds(sentences)
        if not files:
            facts.append(Fact("attachment_missing", GROUP, 4, "The text says something is attached, and the message has no attachment."))
        elif all(real in _IMAGES for _, _, real in files):
            if kinds & set(_OK_REAL):
                facts.append(Fact("attachment_only_images", GROUP, 4,
                                  "The text says a document is attached, and the only attachments are images (a signature logo, perhaps)."))
        else:
            named = [n for s in sentences for n in _names(s)]
            if named and not any(n in f or f in n for n in named for _, f, _ in files if f):
                facts.append(Fact("attachment_name_differs", GROUP, 5,
                                  f"The text names the file {named[0][:60]}, and no attachment has that name."))
            kind = _kind_fact(kinds, files)
            if kind:
                facts.append(kind)
    facts += _secret_facts(current, files)
    facts += _recipient_facts(msg, files, own_domains)
    return facts
