"""Every indicator of one mail, where it was seen and what to do with it.

Pure: bytes in, findings out. No database and no network; the caller says what is allow-listed.
Design: docs/specs/2026-12-25-ioc-extraction-design.md
"""
from __future__ import annotations

import hashlib
import ipaddress
import logging
import re
from dataclasses import dataclass
from email import message_from_bytes, policy
from email.utils import getaddresses
from html.parser import HTMLParser
from urllib.parse import urlsplit

from common.calendar_text import parse_ics
from common.visible_text import html_to_visible
from mail_feeder.mail_utils.meioc import tldcache
from url_process.url_utils.url_unwrap import unwrap_url
from workflows.unpack import Budget, archive_kind, unpack

logger = logging.getLogger(__name__)

VERSION = 1
MAX_VALUES = 500  # per mail
MAX_PART = 1024 * 1024  # characters of one part that are read
MAX_URL = 4096
ANALYZE, RECORD, REJECTED = "analyze", "record", "rejected"
_RANK = {ANALYZE: 0, RECORD: 1, REJECTED: 2}
_ANALYZED_KINDS = {"url", "domain", "ipv4", "ipv6", "md5", "sha1", "sha256", "email"}
_HASH_KINDS = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}
# a bare name ending like this is a file, also where the ending is a real top level domain (.zip, .mov, .sh, .py, .md)
_FILE_EXT = frozenset(
    "zip mov sh py md exe dll scr bat ps1 vbs js hta lnk iso img rar 7z pdf doc docx docm xls xlsx xlsm ppt pptx "
    "png jpg jpeg gif svg bmp webp html htm txt csv eml msg ics".split())

# Defanging. Every rule needs text touching on both sides, so prose like "noon (at) the" or "f(.)" stays.
_DEFANG = [(re.compile(rx, re.IGNORECASE), to) for rx, to in (
    (r"(?<![a-z])h(?:xx|\*\*)p(?=s?[\[:])", "http"),
    (r"\[(https?)\]", r"\1"),
    (r"(?<=[a-z])\[://\](?=[\w\[])", "://"),
    (r"(?<=[\w])\[:\](?=[\w:/])", ":"),
    (r"(?<=[\w-])(?:\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\))(?=[\w-])", "."),
    (r"(?<=[\w-])(?:\[@\]|\[at\]|\(at\))(?=[\w-])", "@"),
)]

_MESSAGE_ID = re.compile(r"\b(?:message-id|in-reply-to|references)\s*:\s*(<[^<>\s]{1,300}>)", re.IGNORECASE)
_URL = re.compile(r"(?<![\w.])(?:https?://|www\.)[^\s<>\"'`]+", re.IGNORECASE)
_EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]{1,64}@(?:[\w-]{1,63}\.){1,8}(?:xn--[\w-]{2,59}|[^\W\d_]{2,24})(?![\w-])")
_DOMAIN = re.compile(r"(?<![\w@./\\-])(?:[\w-]{1,63}\.){1,10}(?:xn--[\w-]{2,59}|[^\W\d_]{2,24})(?![\w-])")
_SSDEEP = re.compile(r"(?<![\w/+:])\d{1,10}:[A-Za-z0-9/+]{6,64}:[A-Za-z0-9/+]{6,64}(?![\w/+:])")
_CVE = re.compile(r"(?<!\w)CVE-\d{4}-\d{4,7}(?!\w)", re.IGNORECASE)
_IBAN = re.compile(r"(?<!\w)[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?(?!\w)")
_WALLET = re.compile(r"(?<!\w)(?:bc1[ac-hj-np-z02-9]{25,60}|[13][1-9A-HJ-NP-Za-km-z]{25,34}|0x[0-9a-fA-F]{40})(?!\w)")
_PHONE = re.compile(r"(?<![\w+])\+\d{1,3}(?:[ .()-]{0,2}\d){6,14}(?!\w)")
_IPV6 = re.compile(r"(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f]{1,4})?(?![\w:])")
_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w|\.\d)")
_VERSION_BEFORE = re.compile(r"(?:(?<!\w)(?:version|build|release|section|v\.?)|§)\s*$", re.IGNORECASE)
_HASH = re.compile(r"(?<!\w)(?:[0-9a-fA-F]{128}|[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})(?!\w)")
# inside markup and URLs a hex run may touch letters ("c-<hex>", "x<hex>")
_HASH_ANYWHERE = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{128}|[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})(?![0-9a-fA-F])")
_CSS_URL = re.compile(r"url\(\s*['\"]?([^'\")\s]{1,4096})", re.IGNORECASE)
_REFRESH_URL = re.compile(r"url\s*=\s*['\"]?([^'\"\s]+)", re.IGNORECASE)
_MARKUP_HEAD = re.compile(rb"<(?:!doctype html|html|head|body|a\s|script|svg|form|meta|iframe)", re.IGNORECASE)


@dataclass(frozen=True)
class Finding:
    kind: str
    value: str
    place: str
    raw: str
    decision: str
    reason: str = ""


@dataclass
class Result:
    findings: list[Finding]
    dropped: int = 0


def _defang(token: str) -> str:
    for rx, to in _DEFANG:
        token = rx.sub(to, token)
    return token


class _Text:
    """A text with defanging undone, which still knows how each changed word was written."""

    def __init__(self, text: str):
        parts, self.written, at = re.split(r"(\s+)", text[:MAX_PART]), [], 0
        for i, part in enumerate(parts):
            clean = _defang(part)
            if clean != part:
                self.written.append((at, at + len(clean), part))
                parts[i] = clean
            at += len(clean)
        self.text = "".join(parts)

    def raw(self, start: int, end: int) -> str:
        for first, last, original in self.written:
            if first <= start < last:
                return original
        return self.text[start:end]

    def take(self, rx: re.Pattern):
        """Yield the matches and blank them, so a later pattern does not read them again."""
        spans = []
        for match in rx.finditer(self.text):
            spans.append(match.span())
            yield match
        if spans:
            pieces, at = [], 0
            for start, end in spans:
                pieces += [self.text[at:start], " " * (end - start)]
                at = end
            self.text = "".join(pieces) + self.text[at:]


def _trim(address: str) -> str:
    """Cut the punctuation and the unmatched closing bracket a sentence leaves on a URL."""
    end = len(address)
    extra = {close: address.count(close) - address.count(opening) for opening, close in ("()", "[]", "{}")}
    while end:
        last = address[end - 1]
        if last in ".,;:!?'":
            end -= 1
        elif extra.get(last, 0) > 0:
            extra[last] -= 1
            end -= 1
        else:
            break
    return address[:end]


def _iban_ok(value: str) -> bool:
    return 15 <= len(value) <= 34 and int("".join(str(int(c, 36)) for c in value[4:] + value[:4])) % 97 == 1


def _base58_ok(value: str) -> bool:
    """The checksum of a legacy Bitcoin address; random letters fail it."""
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    number = 0
    for char in value:
        number = number * 58 + alphabet.index(char)
    try:
        data = number.to_bytes(25, "big")
    except OverflowError:
        return False
    return hashlib.sha256(hashlib.sha256(data[:21]).digest()).digest()[:4] == data[21:]


class _Extractor:
    def __init__(self, own_domains, allowed):
        self.own = [d.lower() for d in own_domains if d]
        self.allowed = allowed
        self.found: dict[tuple[str, str, str], Finding] = {}

    # ── one value ─────────────────────────────────────────────────────────

    def add(self, kind, value, place, raw, decision=None, reason=""):
        if not value:
            return
        decision = decision or (ANALYZE if kind in _ANALYZED_KINDS else RECORD)
        if decision == ANALYZE:
            host = {"url": lambda: urlsplit(value).hostname or "", "domain": lambda: value,
                    "email": lambda: value.rsplit("@", 1)[-1]}.get(kind, lambda: "")().lower()
            if host and any(host == d or host.endswith("." + d) for d in self.own):
                decision, reason = RECORD, "own domain"
            elif self.allowed(kind, value):
                decision, reason = RECORD, "allow-listed"
        key = (kind, value, place)
        kept = self.found.get(key)
        if kept is None or _RANK[decision] < _RANK[kept.decision]:
            self.found[key] = Finding(kind, value, place, raw[:2048], decision, reason)

    def host(self, name, place, raw):
        """A host name: its registered domain is analyzed, the full name recorded."""
        name = name.lower().rstrip(".")
        domain = tldcache(name).registered_domain
        if not domain:
            return False
        self.add("domain", domain, place, raw)
        if name not in (domain, "www." + domain):
            self.add("hostname", name, place, raw)
        return True

    def ip(self, value, place, raw, decision=None):
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return False
        kind = f"ipv{address.version}"
        if not address.is_global:
            self.add(kind, str(address), place, raw, REJECTED, "not a public address")
        else:
            self.add(kind, str(address), place, raw, decision)
        return True

    def url(self, address, place, raw, unwrap=True):
        address = _trim(address[:MAX_URL])
        if address.lower().startswith("www."):
            address = "http://" + address
        try:
            host = urlsplit(address).hostname
        except ValueError:
            return
        if not host:
            return
        if not self.ip(host, place, raw) and not self.host(host, place, raw):
            return
        self.add("url", address, place, raw)
        for match in _HASH_ANYWHERE.finditer(address):
            value = match.group().lower()
            self.add(_HASH_KINDS[len(value)], value, place, raw, REJECTED, "inside a URL")
        if unwrap:  # SafeLinks, URLDefense: the real target is its own value
            for target in unwrap_url(address):
                self.url(target, place, raw, unwrap=False)

    def email(self, address, place, raw, with_domain=False):
        address = address.lower()
        domain = address.rsplit("@", 1)[-1]
        if domain.rsplit(".", 1)[-1] in _FILE_EXT:  # logo@2x.png
            self.add("filename", address, place, raw)
        elif tldcache(domain).registered_domain:
            self.add("email", address, place, raw)
            if with_domain:
                self.host(domain, place, raw)

    def phone(self, written, place, raw):
        digits = re.sub(r"\D", "", written)
        if 8 <= len(digits) <= 15:
            self.add("phone", "+" + digits, place, raw)

    # ── text and markup ───────────────────────────────────────────────────

    def text(self, content, place):
        text = _Text(content)

        def taken(rx):
            for match in text.take(rx):
                yield match, match.group(), text.raw(*match.span())

        for match, _, raw in taken(_MESSAGE_ID):
            self.add("message_id", match.group(1), place, raw)
            for found in _HASH_ANYWHERE.finditer(match.group(1)):
                value = found.group().lower()
                self.add(_HASH_KINDS[len(value)], value, place, raw, REJECTED, "in a message ID")
        for _, value, raw in taken(_URL):
            self.url(value, place, raw)
        for _, value, raw in taken(_EMAIL):
            self.email(value, place, raw)
        for _, value, raw in taken(_SSDEEP):
            self.add("ssdeep", value, place, raw)
        for _, value, raw in taken(_CVE):
            self.add("cve", value.upper(), place, raw)
        for _, value, raw in taken(_IBAN):
            if _iban_ok(value.replace(" ", "")):
                self.add("iban", value.replace(" ", ""), place, raw)
        for _, value, raw in taken(_WALLET):
            if value[0] not in "13" or _base58_ok(value):
                self.add("wallet", value, place, raw)
        for _, value, raw in taken(_PHONE):
            self.phone(value, place, raw)
        for _, value, raw in taken(_IPV6):
            if len(value) > 2:
                self.ip(value, place, raw)
        for match, value, raw in taken(_IPV4):
            if _VERSION_BEFORE.search(match.string, max(0, match.start() - 12), match.start()):
                self.add("ipv4", value, place, raw, REJECTED, "version or section number")
            else:
                self.ip(value, place, raw)
        for _, value, raw in taken(_HASH):
            self.add(_HASH_KINDS[len(value)], value.lower(), place, raw)
        for _, value, raw in taken(_DOMAIN):
            ending = value.rsplit(".", 1)[1]
            if ending.lower() in _FILE_EXT:
                self.add("filename", value, place, raw)
            elif not (ending[0].isupper() and not value.isupper()):  # "the end.It works"
                self.host(value, place, raw)

    def markup(self, source, text_place):
        parser = _Markup()
        try:
            parser.feed(source[:MAX_PART])
            parser.close()
        except Exception as exc:  # noqa: BLE001  # hostile markup must not stop the rest
            logger.warning("markup not fully read (%s)", type(exc).__name__)
        for place, value in parser.targets:
            target = _defang(value.strip())
            lower = target.lower()
            if lower.startswith(("http://", "https://", "www.")):
                self.url(target, place, value)
            elif lower.startswith("mailto:"):
                self.email(target[7:].split("?")[0], place, value)
            elif lower.startswith("tel:"):
                self.phone(target[4:], place, value)
        for value in parser.other:
            for match in _HASH_ANYWHERE.finditer(value):
                found = match.group().lower()
                self.add(_HASH_KINDS[len(found)], found, text_place, found, REJECTED, "in HTML markup")
        self.text(html_to_visible(source[:MAX_PART]).visible, text_place)

    # ── the mail ──────────────────────────────────────────────────────────

    def headers(self, message):
        def values(name):
            try:
                return [str(v) for v in message.get_all(name, [])]
            except Exception as exc:  # noqa: BLE001  # a malformed header is skipped
                logger.warning("header %s unreadable (%s)", name, type(exc).__name__)
                return []

        for subject in values("Subject"):
            self.add("subject", subject.strip(), "subject", subject)
            self.text(subject, "subject")
        for name in ("From", "Reply-To", "Return-Path", "Sender"):
            place = name.lower()
            for display, address in getaddresses(values(name)):
                if "@" in address:
                    self.email(address, place, address, with_domain=True)
                if display and name == "From":
                    self.add("display_name", display.strip(), place, display)
        for name in ("Received", "X-Originating-IP"):
            for line in values(name):
                for rx in (_IPV4, _IPV6):
                    for match in rx.finditer(line):
                        try:
                            public = ipaddress.ip_address(match.group()).is_global
                        except ValueError:
                            continue
                        if public:  # recorded only: a real mail passes several, and they can be forged
                            self.ip(match.group(), name.lower(), match.group(), RECORD)
        for name in ("User-Agent", "X-Mailer"):
            for agent in values(name):
                self.add("user_agent", agent.strip(), "user-agent", agent)
        for message_id in values("Message-ID"):
            self.add("message_id", message_id.strip(), "message-id", message_id)

    def content(self, data, name, mime, charset, place, budget):
        """One part, or one member of an archive (``budget`` None: already unpacked)."""
        lower = name.lower()
        if archive_kind(data, lower) and mime != "text/calendar":
            if budget is not None:
                for member, inner in unpack(data, name, [], budget).files:
                    self.add("filename", member, "attachment-name", member)
                    self.content(inner, member, "", None, "attachment", None)
            return
        if mime in ("text/calendar", "application/ics") or lower.endswith(".ics"):
            invite = parse_ics(data)
            for address in invite.urls:
                self.url(address, "calendar", address)
            for address in invite.emails:
                self.email(address, "calendar", address)
            return
        is_markup = (mime in ("text/html", "image/svg+xml") or lower.endswith((".html", ".htm", ".xhtml", ".svg"))
                     or (not mime.startswith("text/") and _MARKUP_HEAD.search(data[:2048])))
        if not is_markup and not mime.startswith(("text/", "message/")) and not lower.endswith((".txt", ".csv")):
            return
        try:
            text = data[:MAX_PART].decode(charset or "utf-8", errors="replace")
        except LookupError:
            text = data[:MAX_PART].decode("utf-8", errors="replace")
        if is_markup:
            self.markup(text, "html" if place == "text" else place)
        else:
            self.text(text, place)

    def parts(self, message):
        budget = Budget()
        for part in message.walk():
            if part.is_multipart():
                continue
            try:
                name = part.get_filename() or ""
                data = part.get_payload(decode=True) or b""
                attached = bool(name) or part.get_content_disposition() == "attachment"
                if name:
                    self.add("filename", name, "attachment-name", name)
                self.content(data, name, part.get_content_type(), part.get_content_charset(),
                             "attachment" if attached else "text", budget)
            except Exception as exc:  # noqa: BLE001  # one broken part must not lose the others
                logger.warning("mail part not read (%s)", type(exc).__name__)


class _Markup(HTMLParser):
    """The addresses markup points at, by kind of place, and every other attribute and style text."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.targets: list[tuple[str, str]] = []
        self.other: list[str] = []
        self._style = False

    def handle_starttag(self, tag, attrs):
        self._style = tag == "style"
        values = {name: value or "" for name, value in attrs}
        places = {}
        if tag in ("a", "area"):
            places = {"href": "link", "xlink:href": "link"}
        elif tag == "form":
            places = {"action": "form"}
        elif tag in ("button", "input"):
            places = {"formaction": "form"}
        elif tag in ("iframe", "frame"):
            places = {"src": "frame"}
        elif tag == "img":
            places = {"src": "image"}
        elif tag == "image":  # SVG
            places = {"href": "image", "xlink:href": "image"}
        refresh = tag == "meta" and values.get("http-equiv", "").lower() == "refresh"
        for name, value in values.items():
            if name in places:
                self.targets.append((places[name], value))
                if not value.lower().startswith(("http://", "https://", "www.", "cid:", "data:")):
                    self.other.append(value)
                continue
            if name == "style":
                self.targets += [("css", found) for found in _CSS_URL.findall(value)]
                value = _CSS_URL.sub(" ", value)
            elif refresh and name == "content":
                self.targets += [("refresh", found) for found in _REFRESH_URL.findall(value)]
                continue
            self.other.append(value)

    def handle_endtag(self, tag):
        if tag == "style":
            self._style = False

    def handle_data(self, data):
        if self._style:
            self.targets += [("css", found) for found in _CSS_URL.findall(data)]
            self.other.append(_CSS_URL.sub(" ", data))


def extract(raw_mail: bytes, *, own_domains=(), allowed=lambda kind, value: False, qr_texts=()) -> Result:
    """``allowed(kind, value)``: True for a value the caller's allow lists name."""
    extractor = _Extractor(own_domains, allowed)
    try:
        message = message_from_bytes(raw_mail, policy=policy.default)
        extractor.headers(message)
        extractor.parts(message)
    except Exception as exc:  # noqa: BLE001  # hostile input gives what was read so far
        logger.warning("mail not fully read (%s)", type(exc).__name__)
    for text in qr_texts:
        extractor.text(text, "qr")

    findings = sorted(extractor.found.values(), key=lambda f: _RANK[f.decision])
    values = list(dict.fromkeys((f.kind, f.value) for f in findings))
    kept = set(values[:MAX_VALUES])
    dropped = len(values) - len(kept)
    if dropped:
        logger.warning("%d values over the limit of %d were dropped", dropped, MAX_VALUES)
    return Result([f for f in findings if (f.kind, f.value) in kept], dropped)
