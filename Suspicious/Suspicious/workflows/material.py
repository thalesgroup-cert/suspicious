"""What the checks read: the message, its items, the lists and the sender proof, from a case or from a mail file.

Everything that reads a store or a table happens here, once; the checks only read the result. Errors are caught and
written down: a message that cannot be read is ``msg=None`` with the reason, never an exception.

The two sources do not give the same items, so measurements report them apart:

- a case gives the observables stored with it: ip, hash and file items, and each URL's ``analyzed_url``, are found only
  there; its sender proof (``ai_may_be_overruled``) fails on any hash, that is on any attachment;
- a mail file gives links, addresses (the recipients included, which a case does not store as items) and their domains,
  and never proves its sender unless the caller says the header block came from our own gateway.
"""
from __future__ import annotations

import email
import email.policy
import logging
import re
from dataclasses import dataclass
from email.message import EmailMessage
from urllib.parse import unquote, urlsplit

from celery.exceptions import SoftTimeLimitExceeded

from case_handler.models import Case
from connectors.contrib.ai_model.mailtext import mail_archive_for
from connectors.contrib.attachment_checks.checks import attachments
from connectors.contrib.attachment_checks.source import MAX_EML_BYTES, read_eml
from connectors.contrib.domain_intel.connector import company_domains
from connectors.contrib.domain_intel.names import find_lookalike, registrable
from connectors.contrib.mail_consistency.checks import _URL, _addresses, _hrefs
from connectors.contrib.misp.internal import url_host
from connectors.contrib.url_evidence import facts as url_facts
from connectors.contrib.watcher.brand import watcher_brand
from cortex_job.cortex_utils.case_targets import collect_case_targets
from score_process.scoring.case_score_calculation import _is_address_deny_listed, get_deny_listed_domains_set
from score_process.scoring.trusted_sender import _listed, ai_may_be_overruled, authenticated_company_sender
from settings.config import get_config

from .facts import from_lookalike, total

logger = logging.getLogger("workflows")

MAX_LINKS = 20
MAX_DOMAINS = 20
SORTED = 200  # links or domains whose points are worked out to pick the worst
MAX_FOUND_LINKS = 1000  # distinct links read from a mail file; the others are only counted
MAX_LABEL = 300
MAX_PATH = 100  # characters of the first segment of a link's path kept in its label
MAX_BODY = 2_000_000  # characters of HTML, and of plain text, that the body checks read
MAX_HEADER = 8_000  # characters of one header value that the checks read
MAX_ADDRESS_HEADER = 40_000  # of a plain address list: 500 recipients written "Lastname, Firstname" <address>
MAX_DENSE = 1_000  # of an address header that is not a plain list
MAX_PART_HEADER = 1_000  # of a Content-* header of a MIME part
MAX_PART_NAME_HEADER = 4_000  # of a part's Content-Type or Content-Disposition: a long RFC 2231 file name
# the Content-* headers of the parts, a header over MAX_PART_HEADER counted as len * len / MAX_PART_HEADER: its cost
# grows faster than its length
MAX_PART_CONTENT = 128_000
MAX_PART_HEADERS = 1_000_000  # characters of all the headers after the message's own block
MAX_HEADER_BLOCK = 64_000  # bytes of the message's header block that the checks read
_ADDRESS_HEADERS = frozenset({"from", "sender", "reply-to", "to", "cc", "bcc", "resent-from", "resent-sender",
                              "resent-to", "resent-cc", "resent-bcc"})
# kept from a header block over MAX_HEADER_BLOCK; the rest is taken as filler
_KEPT = frozenset({b"from", b"sender", b"reply-to", b"to", b"cc", b"subject", b"date", b"message-id", b"in-reply-to",
                   b"references", b"mime-version", b"content-type", b"content-transfer-encoding", b"content-disposition",
                   b"content-id", b"content-description", b"authentication-results", b"received-spf",
                   b"arc-authentication-results", b"dkim-signature", b"return-path", b"x-originating-ip", b"list-id",
                   b"auto-submitted", b"list-unsubscribe", b"precedence"})
_TWICE = frozenset({b"from", b"sender", b"reply-to"})  # kept twice whatever the budget: a second one is a fact
# a plain address list: entries of at most 256 characters, `name <address>` or a bare address, joined by commas
_ENTRY = r'(?:(?:"[^"\\]{0,256}+"|[^"\\<>,()]{0,256}+)\s*+<[^<>"\\(),\s]{1,256}+>|[^<>"\\(),\s]{1,256}+)'
_PLAIN = re.compile(rf"\s*+{_ENTRY}(?:\s*+,\s*+{_ENTRY})*+\s*+")
_TOKEN = re.compile(r"[A-Za-z0-9_=-]{33,}")
HEADERS_CUT = "a header or a body part was too long and was cut"
TYPES = {"url": "link", "domain": "domain", "mail": "address", "ip": "ip", "hash": "hash", "file": "file"}
_DENY_SOURCE = {"link": "URL", "domain": "Domain", "address": "Mail Address"}
_LISTED_KIND = {"link": "url", "domain": "domain", "ip": "ip", "address": "address"}
_HEADER_END = re.compile(rb"\r?\n\r?\n")


@dataclass(frozen=True)
class Item:
    type: str  # link | domain | address | ip | hash | file
    label: str
    obj: object | None = None  # the stored observable; for a mail file, the full text when the label is not all of it


@dataclass
class Material:
    msg: EmailMessage | None
    error: str  # why msg is None
    items: list[Item]
    left_out: dict[str, int]
    deny_reason: str
    sender_proven: bool
    case: object | None
    items_error: str = ""  # the items could not be read: no item check may say "nothing found"
    lists_error: str = ""  # the deny list could not be read: not "not listed"
    own_headers: bool = False  # the header block may be believed: not that of an uploaded file or a web upload
    qr_code: bool | None = None  # None: no QR reading, as for a mail file
    qr_error: str = ""
    earlier_cases: int | None = None  # earlier cases of the same sender; None: not counted, as for a mail file
    earlier_error: str = ""
    headers_cut: bool = False  # a header or a body part was cut to its cap: what reads the message cannot give a clean answer
    headers_padded: bool = False  # the header block was over MAX_HEADER_BLOCK, which is itself a fact
    show_matches: bool = False  # a try only: a text pattern names what it found. A stored run never sets it


def label(text, kind: str = "") -> str:
    """What is kept of an item: printable, cut, and for a link its host and the first segment of its path only, as
    "..." when it holds an "@" or a run of over 32 letters, digits, "_", "=" or "-". A query, a fragment, a later
    segment, a user name or such a segment can carry the reader's address or a token."""
    text = "".join(c for c in str(text) if c.isprintable())
    if kind == "link":
        try:
            parts = urlsplit(text if "//" in text else "//" + text)
            host = parts.hostname or ""
            # the first segment of the path, nothing after a ";": later segments and parameters can carry a token
            first, *more = parts.path.split(";")[0].lstrip("/").split("/", 1)
            if "@" in unquote(first) or _TOKEN.search(first):
                first, more = "...", []
            path = ("/" + first[:MAX_PATH] if parts.path else "") + ("/..." if more and more[0] else "")
            text = f"{parts.scheme + '://' if parts.scheme else ''}{f'[{host}]' if ':' in host else host}{path}"
        except ValueError:
            text = "a link that cannot be read"
    return text[:MAX_LABEL]


def value(item: Item) -> str:
    """The full text of an item: its label may have been cut."""
    obj = item.obj
    if obj is None or isinstance(obj, str):
        return obj or item.label
    return str(getattr(obj, "address", None) or getattr(obj, "value", None) or item.label)


def host_of(item: Item) -> str:
    text = value(item).strip().lower().rstrip(".")
    if item.type == "link":
        return url_host(text).rstrip(".")
    if item.type == "address":
        return text.rpartition("@")[2]
    return text if item.type == "domain" else ""


class _Capped(email.policy.EmailPolicy):
    """``email.policy.default`` with every header value cut to its cap, and parsed once per message.

    The stdlib header parser costs about the square of a value's length (each encoded word keeps a copy of the rest of
    the value, each token copies the rest of the string), and it parses a header again at every read: a 140 KB Subject
    cost 700 MB, an 8 KB From of quotes 12 s. ``top`` is the number of headers of the message's own block: those
    after it belong to MIME parts or attached mails, and only their Content-* headers are read. ``cut`` collects the
    names of the headers that were cut."""

    parsed = None  # dict: (name, value) -> header object, one per message
    cut = None  # list of header names
    top = 0
    counts = None  # [headers seen, characters of the headers after the top block, MAX_PART_CONTENT used]

    def header_source_parse(self, sourcelines):
        name, value = super().header_source_parse(sourcelines)
        key = name.strip().lower()
        limit = MAX_HEADER
        if key in _ADDRESS_HEADERS:
            limit = MAX_ADDRESS_HEADER if len(value) <= MAX_DENSE or _PLAIN.fullmatch(value) else MAX_DENSE
        self.counts[0] += 1
        if self.counts[0] > self.top:
            self.counts[1] += len(value)
            if key.startswith("content-"):
                limit = MAX_PART_NAME_HEADER if key in ("content-type", "content-disposition") else MAX_PART_HEADER
                kept = min(len(value), limit)
                self.counts[2] += max(kept, kept * kept // MAX_PART_HEADER)
            if self.counts[1] > MAX_PART_HEADERS or self.counts[2] > MAX_PART_CONTENT:
                limit = 0
        if len(value) > limit:
            self.cut.append(name)
            value = value[:limit]
        return name, value

    def header_fetch_parse(self, name, value):
        key = (name, value)
        if key not in self.parsed:
            self.parsed[key] = super().header_fetch_parse(name, value)
        return self.parsed[key]


def _entries(block: bytes) -> list[list[bytes]]:
    """The header block as headers, each the list of its lines (folded lines join the header above)."""
    entries: list[list[bytes]] = []
    for line in block.splitlines(keepends=True):
        if entries and line[:1] in (b" ", b"\t"):
            entries[-1].append(line)
        else:
            entries.append([line])
    return entries


def _structural(entries: list[list[bytes]]) -> bytes:
    """The headers the checks need from an oversized block, wherever they sit, each cut to MAX_HEADER bytes: the first
    of each name (the first two of From, Sender and Reply-To), then the others while the block stays under
    MAX_HEADER_BLOCK. The rest, filler, is left out."""
    kept, seen, size = [], {}, 0
    for lines in entries:
        name = lines[0].split(b":", 1)[0].strip().lower()
        if name not in _KEPT:
            continue
        text = b"".join(lines)[:MAX_HEADER].rstrip(b"\r\n") + b"\n"
        if seen.get(name, 0) < (2 if name in _TWICE else 1) or size + len(text) <= MAX_HEADER_BLOCK:
            kept.append(text)
            seen[name] = seen.get(name, 0) + 1
            size += len(text)
    return b"".join(kept)


def parse(raw: bytes) -> tuple[EmailMessage, bool, bool]:
    """(the message, whether a header or a body part was cut, whether the header block was over MAX_HEADER_BLOCK). An
    oversized block keeps its structural headers only; each header value and each HTML or plain body part is cut to its
    cap; a check that reads a cut message cannot give a clean answer."""
    end = _HEADER_END.search(raw)
    block = end.start() if end else len(raw)
    padded = block > MAX_HEADER_BLOCK
    head = _structural(_entries(raw[:block])) if padded else raw[:block]
    if padded:
        raw = head + raw[block:]
    policy = _Capped(parsed={}, cut=[], top=len(_entries(head)), counts=[0, 0, 0])
    msg = email.message_from_bytes(raw, policy=policy)
    bodies_cut = _cut_bodies(msg)
    return msg, padded or bool(policy.cut) or bodies_cut, padded


def _cut_bodies(msg) -> bool:
    """Each HTML or plain body part cut to MAX_BODY characters, so that no check reads more (the shared mail
    consistency code reads a body whole); whether one was cut."""
    cut = False
    for part in _body_parts(msg):
        kind = part.get_content_subtype()
        # the encoded payload is never shorter than its text: only a long one is decoded here
        if kind in ("html", "plain") and len(part.get_payload()) > MAX_BODY and len(text := _text_of(part)) > MAX_BODY:
            # its other headers stay (a named text part is still an attachment); one character past the cap, so that
            # bodies() still tells the body checks it was not read in full
            del part["Content-Transfer-Encoding"]
            part.set_payload(text[:MAX_BODY + 1], "utf-8")
            cut = True
    return cut


def _cap(items: list[Item]) -> tuple[list[Item], dict[str, int]]:
    """The worst links and domains first, at most MAX_LINKS and MAX_DOMAINS of them; the others are counted."""
    company = company_domains()
    keywords, watched = watcher_brand()
    links = [i for i in items if i.type == "link"]
    head = sorted(links[:SORTED], key=lambda i: -url_facts.total(url_facts.evaluate(value(i), company | watched, keywords)))
    kept_links = (head + links[SORTED:])[:MAX_LINKS]
    checked = {host_of(i) for i in kept_links}
    domains = [i for i in items if i.type == "domain" and host_of(i) not in checked]
    head = sorted(domains[:SORTED], key=lambda i: -total(from_lookalike(find_lookalike(host_of(i), company), host_of(i))))
    kept_domains = (head + domains[SORTED:])[:MAX_DOMAINS]
    left_out = {k: n for k, n in (("link", len(links) - len(kept_links)), ("domain", len(domains) - len(kept_domains))) if n}
    others = [i for i in items if i.type not in ("link", "domain")]
    return kept_links + kept_domains + others, left_out


def _deny(items: list[Item]) -> str:
    """The first deny-listed host of the items, "" when none is. Raises when the list cannot be read."""
    deny = get_deny_listed_domains_set()
    for item in items:
        host = host_of(item)
        if item.type in _DENY_SOURCE and host and _is_address_deny_listed(host, deny, logger):
            return f"{_DENY_SOURCE[item.type]} deny-listed: {label(host)}"
    return ""


def _build(msg, error, items, case, items_error, proof, skipped_links=0, own_headers=False) -> Material:
    deny_reason, lists_error = "", items_error
    if not items_error:
        try:
            deny_reason = _deny(items)
        except SoftTimeLimitExceeded:
            raise
        except Exception as exc:  # noqa: BLE001 -- an unread deny list is a failed check, never "not listed"
            lists_error = f"the deny list could not be read ({type(exc).__name__})"
    proven = False
    if not lists_error:
        try:
            proven = bool(proof())
        except SoftTimeLimitExceeded:
            raise
        except Exception:  # noqa: BLE001 -- the sender proof fails closed
            logger.warning("workflows: sender proof failed", exc_info=True)
    try:
        kept, left_out = _cap(items)
        if skipped_links:
            left_out["link"] = left_out.get("link", 0) + skipped_links
    except SoftTimeLimitExceeded:
        raise
    except Exception as exc:  # noqa: BLE001 -- items that cannot be ordered cannot be checked
        kept, left_out, items_error = [], {}, items_error or f"the items could not be read ({type(exc).__name__})"
    return Material(msg, error, kept, left_out, deny_reason, proven, case, items_error, lists_error or items_error,
                    own_headers)


def from_case(case) -> Material:
    msg, error, own_headers, cut, padded = None, "", False, False, False
    try:
        archive = mail_archive_for(case)
        raw = read_eml(archive) if archive else None
        if archive is None:
            error = "the case has no mail"
        elif raw is None:
            error = "not stored or too large"
        else:
            msg, cut, padded = parse(raw)
            # as trusted_sender.read_mail_headers: a web upload has no bucket, and its uploader wrote its headers
            own_headers = bool(getattr(archive, "bucket_name", ""))
    except SoftTimeLimitExceeded:
        raise
    except Exception:  # noqa: BLE001 -- the store or the parser: the message checks fail with the reason
        msg, error = None, error or "store unavailable"
    items, items_error = [], ""
    try:
        items = case_items(case)
    except SoftTimeLimitExceeded:
        raise
    except Exception as exc:  # noqa: BLE001
        items_error = f"the items could not be read ({type(exc).__name__})"
    material = _build(msg, error, items, case, items_error,
                      lambda: msg is not None and not cut and ai_may_be_overruled(case), own_headers=own_headers)
    material.headers_cut, material.headers_padded = cut, padded
    try:
        mail = getattr(case.fileOrMail, "mail", None)
        material.qr_code = any(f["flag"] == "qr_code" for f in getattr(mail, "content_flags", None) or [])
    except SoftTimeLimitExceeded:
        raise
    except Exception:  # noqa: BLE001 -- unread flags are a failed check, never "no QR code"
        material.qr_code, material.qr_error = False, "the QR code flags could not be read"
    try:
        material.earlier_cases = _earlier_cases(case)
    except SoftTimeLimitExceeded:
        raise
    except Exception as exc:  # noqa: BLE001 -- the class name only: a database error may quote the address
        material.earlier_error = type(exc).__name__
    return material


def _earlier_cases(case) -> int | None:
    """Cases reported before this one whose mail has the same sender address; None when no sender is stored."""
    # Mail.mail_from is the bare address, stored lower case (mail_feeder.email_contract.extract_address)
    sender = (getattr(getattr(case.fileOrMail, "mail", None), "mail_from", "") or "").lower()
    return Case.objects.filter(pk__lt=case.pk, fileOrMail__mail__mail_from=sender).count() if sender else None


def case_items(case) -> list[Item]:
    """Every observable stored with the case, before any cap."""
    items = []
    for obj, data_type in collect_case_targets(case):
        if data_type in TYPES:
            text = getattr(obj, "address", None) or getattr(obj, "value", None) or str(obj)
            items.append(Item(TYPES[data_type], label(text, TYPES[data_type]), obj))
    return items


def _text_of(part) -> str:
    try:
        return part.get_content()
    except SoftTimeLimitExceeded:
        raise
    except Exception:  # noqa: BLE001 -- an unknown charset: read the bytes as UTF-8
        return (part.get_payload(decode=True) or b"").decode("utf-8", "replace")


def _texts(msg):
    for part in msg.walk():
        if part.get_content_maintype() != "text" or part.get_content_disposition() == "attachment":
            continue
        yield _text_of(part)


def _body_parts(part):
    """The text parts of the body: nothing of an attachment, not even the parts inside an attached mail."""
    if part.get_content_disposition() == "attachment":
        return
    if part.is_multipart():
        for child in part.get_payload():
            yield from _body_parts(child)
    elif part.get_content_maintype() == "text":
        yield part


def body_parts(msg) -> list:
    """The parts ``bodies`` reads."""
    return list(_body_parts(msg))


def bodies(msg) -> tuple[list[str], list[str], bool]:
    """(HTML parts, plain parts, truncated): at most MAX_BODY characters of each kind, attachments left out."""
    kept = {"html": [], "plain": []}
    room = dict.fromkeys(kept, MAX_BODY)
    truncated = False
    for part in _body_parts(msg):
        kind = part.get_content_subtype()
        if kind in kept:
            text = _text_of(part)
            truncated |= len(text) > room[kind]
            kept[kind].append(text[:room[kind]])
            room[kind] -= len(kept[kind][-1])
    return kept["html"], kept["plain"], truncated


def _urls(msg):
    yield from _hrefs(msg)
    for text in _texts(msg):
        for match in _URL.finditer(text):
            yield match.group(0)


def _items_of(msg) -> tuple[list[Item], int]:
    """The items of a mail file, and how many distinct links past MAX_FOUND_LINKS were only counted."""
    found: dict[tuple[str, str], Item] = {}
    links, skipped = 0, set()

    def add(kind, text):
        text = str(text).strip()
        if text:
            shown = label(text, kind)
            found.setdefault((kind, text), Item(kind, shown, text if shown != text else None))

    for url in _urls(msg):
        url = url.strip()
        if ("link", url) in found:
            continue
        if links >= MAX_FOUND_LINKS:
            skipped.add(url)
            continue
        links += 1
        add("link", url)
    for header in ("From", "Sender", "Reply-To", "To", "Cc"):
        for address in _addresses(msg, header):
            add("address", address.lower())
    for item in list(found.values()):
        host = host_of(item)
        if registrable(host) is not None:
            add("domain", host)
    return list(found.values()), len(skipped)


def _proven(raw: bytes, msg, items: list[Item]) -> bool:
    """Our gateway says DMARC passed for a company sender, every item is allow-listed or ours, and nothing is attached."""
    company = company_domains()
    headers = _HEADER_END.split(raw, 1)[0].decode("utf-8", "replace")
    return (authenticated_company_sender(headers, get_config("scoring.trusted_authserv_ids"), company)
            and not attachments(msg)
            and all(i.type in _LISTED_KIND and _listed(_LISTED_KIND[i.type], value(i), company) for i in items))


def _unread(error: str) -> Material:
    return Material(None, error, [], {}, "", False, None, items_error=error, lists_error=error)


def from_bytes(raw: bytes, headers_trusted: bool = False) -> Material:
    """``headers_trusted``: the header block came from our own gateway. A file someone uploads carries the headers its
    uploader wrote, so by default it proves no sender (as ``trusted_sender.read_mail_headers`` for a web upload)."""
    if len(raw) > MAX_EML_BYTES:
        return _unread("not stored or too large")
    try:
        msg, cut, padded = parse(raw)
    except SoftTimeLimitExceeded:
        raise
    except Exception:  # noqa: BLE001
        return _unread("the mail could not be parsed")
    try:
        (items, skipped), items_error = _items_of(msg), ""
    except SoftTimeLimitExceeded:
        raise
    except Exception as exc:  # noqa: BLE001 -- a broken part: the item checks fail, the message checks still run
        items, skipped, items_error = [], 0, f"the items could not be read ({type(exc).__name__})"
    # a link only counted cannot be shown to be listed
    proof = lambda: headers_trusted and not skipped and not cut and _proven(raw, msg, items)  # noqa: E731
    material = _build(msg, "", items, None, items_error, proof, skipped, own_headers=headers_trusted)
    material.headers_cut, material.headers_padded = cut, padded
    return material
