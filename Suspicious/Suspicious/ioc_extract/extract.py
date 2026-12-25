"""Every indicator of one mail, where it was seen and what to do with it.

Pure: bytes in, findings out. No database and no network; the caller says what is allow-listed.
Design: docs/specs/2026-12-25-ioc-extraction-design.md
"""
from __future__ import annotations

import base64
import codecs
import hashlib
import ipaddress
import logging
import re
import socket
import time
from bisect import bisect_right
from collections import deque
from dataclasses import dataclass
from email import message_from_bytes
from email.header import decode_header, make_header
from email.parser import BytesHeaderParser
from functools import lru_cache
from html.parser import HTMLParser
from urllib.parse import unquote, urljoin, urlsplit

from common.calendar_text import parse_ics
from common.visible_text import html_to_visible
from mail_feeder.mail_utils.meioc import tldcache
from url_process.url_utils.url_unwrap import unwrap_url
from workflows.unpack import Budget, archive_kind, unpack

logger = logging.getLogger(__name__)

VERSION = 3
MAX_VALUES = 500  # per mail
MAX_CHARS = 4 * 1024 * 1024  # read per mail, all parts together
MAX_SECONDS = 10  # per mail
MAX_HEADER = 8000  # characters of one header
MAX_ADDRESSES = 20  # of one sender header
MAX_URL = 4096
ANALYZE, RECORD, REJECTED = "analyze", "record", "rejected"
_RANK = {ANALYZE: 0, RECORD: 1, REJECTED: 2}
_DRAWN = ("image", "css")  # places that only draw the mail
_ANALYZED_KINDS = {"url", "domain", "ipv4", "ipv6", "md5", "sha1", "sha256", "email"}
_HASH_KINDS = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}
# a bare name ending like this is a file, also where the ending is a real top level domain (.zip, .mov, .sh, .py, .md)
_FILE_EXT = frozenset(
    "zip mov sh py md exe dll scr bat ps1 vbs js hta lnk iso img rar 7z pdf doc docx docm xls xlsx xlsm ppt pptx "
    "png jpg jpeg gif svg bmp webp html htm txt csv eml msg ics".split())

_IMAGE_EXT = frozenset("png jpg jpeg gif svg bmp webp".split())
_PLACE_ORDER = {p: n for n, p in enumerate(("link", "form", "refresh", "frame", "from", "reply-to", "return-path",
                                            "sender", "subject", "qr", "calendar", "html", "image", "css",
                                            "attachment", "text"))}
_INVISIBLE = re.compile("[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")
_EDGE = "".join(map(chr, range(33)))  # what a browser drops around an address

# Defanging. Every rule needs text touching on both sides, so prose like "noon (at) the" or "f(.)" stays.
_DEFANG = [(re.compile(rx, re.IGNORECASE), to) for rx, to in (
    (r"(?<![a-z])h(?:xx|\*\*)p(?=s?[\[:])", "http"),
    (r"\[(https?)\]", r"\1"),
    (r"(?<=[a-z])\[://\](?=[\w\[])", "://"),
    (r"(?<=[\w])\[:\](?=[\w:/])", ":"),
    (r"(?<=[\w-])(?:\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\))(?=[\w-])", "."),
    (r"(?<=[\w-])(?:\[@\]|\[at\]|\(at\))(?=[\w-])", "@"),
)]

_MESSAGE_ID = re.compile(r"\b(?:message-id|in-reply-to|references)\s*:\s*(<[^<>\s@/]{1,200}@[^<>\s@/]{1,200}>)",
                         re.IGNORECASE)
# may follow Chinese text or "_" directly; typographic punctuation ends it
_URL = re.compile(r"(?<![A-Za-z0-9.])(?:https?://|www\.)[^\s<>\"'`“”‘’«»，。、；：！？（）《》「」『』【】–—…]+", re.IGNORECASE)
_URL_GLUE = re.compile(r"\]\(|[,;|](?=https?://)", re.IGNORECASE)  # "[url](url)", "url,url"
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
# a link with a path, broken after "/" or "=": what follows is the rest of it
_BROKEN_LINK = re.compile(r"(?:https?://|www\.)[^\s/]+/\S*[^\s/]?[/=]\s{1,3}$", re.IGNORECASE)
_CSS_URL = re.compile(r"url\(\s*['\"]?([^'\")\s]{1,4096})", re.IGNORECASE)
_REFRESH_URL = re.compile(r"^\s*[\d.]*\s*[;,]\s*(?:url\s*=\s*)?['\"]?([^'\"]+)", re.IGNORECASE)
_NUMERIC_HOST = re.compile(r"(?:(?:0x[0-9a-f]+|\d+)\.){0,3}(?:0x[0-9a-f]+|\d+)\.?")
# any local part a header carries: o'brien, SRS0=a/b=...
_HEADER_ADDRESS = re.compile(r'(?<![^\s<>()\[\],;:"@])[^\s<>()\[\],;:"@]+@[\w.-]+')
_BRACKETED = re.compile(r"<([^<>]*@[^<>]*)>")
_HOST_THEN_CJK = re.compile(r"([a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,})(?=[\u3040-\u30ff\u4e00-\u9fff])")
# charsets mail is written in; "punycode" or "idna" decode nothing a reader sees, slowly
_CHARSETS = ("utf", "iso8859", "iso2022", "cp", "koi8", "gb", "big5", "euc", "shift_jis", "ascii", "mac", "tis", "hz")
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
    truncated: bool = False  # part of the mail was not read


@lru_cache(maxsize=4096)
def _registered(name: str) -> str:
    return tldcache(name).registered_domain


def _defang(token: str) -> str:
    for rx, to in _DEFANG:
        token = rx.sub(to, token)
    return token


class _Text:
    """A text with defanging undone, which still knows how each changed word was written."""

    def __init__(self, text: str):
        parts = re.split(r"(\s+)", _INVISIBLE.sub("", text))
        self.starts, self.written, at = [], [], 0
        for i, part in enumerate(parts):
            clean = _defang(part)
            if clean != part:
                self.starts.append(at)
                self.written.append((at + len(clean), part))
                parts[i] = clean
            at += len(clean)
        self.text = self.whole = "".join(parts)  # ``whole`` keeps what take() blanks

    def in_address(self, start: int, end: int) -> bool:
        """Whether this is a piece of an address, path or query, with or without "http://"."""
        before = self.whole[max(0, start - 300):start]
        token = re.search(r"\S*\Z", before).group() + self.whole[start:end + 100].split(None, 1)[0]
        return ("/" in token or token.startswith(("?", "&", "#")) or bool(re.search(r"\?\S*=", token))
                or bool(_BROKEN_LINK.search(before)))

    def raw(self, start: int, end: int) -> str:
        i = bisect_right(self.starts, start) - 1
        if i >= 0 and start < self.written[i][0]:
            return self.written[i][1]
        return self.text[start:end]

    def take(self, rx: re.Pattern, handle, late):
        """Hand over the matches and blank those not refused, so a later pattern does not read them again."""
        spans = []
        for match in rx.finditer(self.text):
            if late():
                break
            if handle(match.group(), self.raw(*match.span()), match) is not False:
                spans.append(match.span())
        if spans:
            pieces, at = [], 0
            for start, end in spans:
                pieces += [self.text[at:start], " " * (end - start)]
                at = end
            self.text = "".join(pieces) + self.text[at:]


def _decode(data: bytes, charset) -> str:
    try:
        name = codecs.lookup(charset or "utf-8").name
        return data.decode(name if name.startswith(_CHARSETS) else "utf-8", errors="replace")
    except (LookupError, ValueError):
        return data.decode("utf-8", errors="replace")


def _mailbox(written: str) -> str:
    """``local@domain`` when the domain is real, else nothing."""
    local, _, domain = written.strip().rpartition("@")
    local, domain = local.strip(' "'), domain.strip().rstrip(".")
    return f"{local}@{domain}" if local and re.fullmatch(r"[\w.-]+", domain) and _registered(domain) else ""


def _header(value) -> str:
    """One header as text: capped, unfolded, encoded words read."""
    value = str(value)
    if len(value) > MAX_HEADER:  # both ends: a sender's address follows its name
        value = value[:MAX_HEADER // 2] + value[-MAX_HEADER // 2:]
    value = value.encode("utf-8", "surrogateescape").decode("utf-8", "replace")
    value = re.sub(r"[\r\n]+", "", value)
    if "=?" in value:
        try:
            return str(make_header(decode_header(value)))
        except Exception as exc:  # noqa: BLE001  # a broken encoded word stays as written
            logger.warning("header not decoded (%s)", type(exc).__name__)
    return value


def _link(value: str, base: str) -> str:
    """A link target as a browser would open it."""
    target = _defang(re.sub(r"[\t\r\n]", "", value.strip(_EDGE)))
    scheme, colon, rest = target.partition(":")
    if colon and scheme.lower() in ("http", "https"):
        head, mark, query = rest.partition("?")
        return f"{scheme}://{head.replace(chr(92), '/').lstrip('/')}{mark}{query}"
    if re.match(r"[\\/]{2}", target):
        return "https://" + target[2:]
    if base and target and not re.match(r"[A-Za-z][A-Za-z0-9+.-]*:", target) and not target.startswith("#"):
        try:
            return urljoin(base, target)
        except ValueError:
            return target
    return target


def _trim(address: str) -> str:
    """Cut the punctuation and the unmatched closing bracket a sentence leaves on a URL."""
    end = len(address)
    extra = {close: address.count(close) - address.count(opening) for opening, close in ("()", "[]", "{}")}
    while end:
        last = address[end - 1]
        if last in ".,;:!?'*":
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
        self.queue: deque = deque()  # (message or part, attached)
        self.later: deque = deque()  # attachments, read once the text of the mail is
        self.chars_left = MAX_CHARS
        self.deadline = time.monotonic() + MAX_SECONDS
        self.truncated = False

    def late(self) -> bool:
        if time.monotonic() <= self.deadline:
            return False
        self.truncated = True
        return True

    def take_chars(self, data):
        """As much of ``data`` as this mail may still spend."""
        kept = data[:max(self.chars_left, 0)]
        self.chars_left -= len(kept)
        self.truncated = self.truncated or len(kept) < len(data)
        return kept

    # ── one value ─────────────────────────────────────────────────────────

    def add(self, kind, value, place, raw, decision=None, reason=""):
        if not value:
            return
        decision = decision or (ANALYZE if kind in _ANALYZED_KINDS else RECORD)
        if decision == ANALYZE and place in _DRAWN:  # logos, pixels, layout files: kept, not analyzed
            decision, reason = RECORD, "image or style"
        if decision == ANALYZE:
            host = {"url": lambda: urlsplit(value).hostname or "", "domain": lambda: value,
                    "email": lambda: value.rsplit("@", 1)[-1]}.get(kind, lambda: "")().lower()
            if host and any(host == d or host.endswith("." + d) for d in self.own):
                decision, reason = RECORD, "own domain"
            elif self.is_allowed(kind, value):
                decision, reason = RECORD, "allow-listed"
        key = (kind, value, place)
        kept = self.found.get(key)
        if kept is None or _RANK[decision] < _RANK[kept.decision]:
            self.found[key] = Finding(kind, value, place, raw[:2048], decision, reason)

    def is_allowed(self, kind, value):
        try:
            return self.allowed(kind, value)
        except Exception as exc:  # noqa: BLE001  # a failing allow list means "not listed"
            logger.warning("allow list not read (%s)", type(exc).__name__)
            return False

    def host(self, name, place, raw):
        """A host name: its registered domain is analyzed, the full name recorded."""
        name = name.lower().rstrip(".")
        domain = _registered(name)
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
        address = address[:MAX_URL]
        if address.lower().startswith("www."):
            address = "http://" + address
        head, mark, query = address.partition("?")
        address = _trim(head.replace("\\", "/") + mark + query)
        try:
            host = urlsplit(address).hostname
        except ValueError:
            return
        if not host:
            return
        glued = _HOST_THEN_CJK.match(host)  # Chinese text written right after an address
        if glued:
            host = glued.group(1)
            address = address[:address.lower().index(host) + len(host)]
        if not self.ip(host, place, raw):
            numeric = ""
            if _NUMERIC_HOST.fullmatch(host):  # 760024073, 0x2d.0x4d.0xc.0x9: a browser opens an address
                try:
                    numeric = socket.inet_ntoa(socket.inet_aton(host.rstrip(".")))
                except OSError:
                    pass
            if not (numeric and self.ip(numeric, place, raw)) and not self.host(host, place, raw):
                self.add("url", address, place, raw, RECORD, "unrecognised host")
                return
        self.add("url", address, place, raw)
        for match in _HASH_ANYWHERE.finditer(address):
            value = match.group().lower()
            self.add(_HASH_KINDS[len(value)], value, place, raw, REJECTED, "inside a URL")
        if unwrap:  # SafeLinks, URLDefense: the real target is its own value
            for target in unwrap_url(address):
                self.url(target, place, raw, unwrap=False)

    def email(self, address, place, raw, with_domain=False, in_text=False):
        address = address.lower()
        domain = address.rsplit("@", 1)[-1]
        if in_text and domain.rsplit(".", 1)[-1] in _IMAGE_EXT:  # logo@2x.png
            self.add("filename", address, place, raw)
        elif _registered(domain):
            self.add("email", address, place, raw)
            if with_domain:
                self.host(domain, place, raw)

    def phone(self, written, place, raw):
        digits = re.sub(r"\D", "", written.replace("(0)", ""))
        if 8 <= len(digits) <= 15:
            self.add("phone", "+" + digits, place, raw)

    # ── text and markup ───────────────────────────────────────────────────

    def urls(self, value, place, raw):
        for piece in _URL_GLUE.split(value):
            self.url(piece, place, raw)

    def text(self, content, place):
        text = _Text(content)

        def message_id(_, raw, match):
            self.add("message_id", match.group(1), place, raw)
            for found in _HASH_ANYWHERE.finditer(match.group(1)):
                value = found.group().lower()
                self.add(_HASH_KINDS[len(value)], value, place, raw, REJECTED, "in a message ID")

        def url(value, raw, match):
            if match.string[match.start() - 1:match.start()] == "_":
                value = value.rstrip("_")
            self.urls(value, place, raw)

        def iban(value, raw, _):
            groups = value.split(" ")
            for end in range(len(groups), 0, -1):  # capitals written after it look like more of it
                number = "".join(groups[:end])
                if _iban_ok(number):
                    self.add("iban", number, place, raw)
                    return end == len(groups)
            return False

        def wallet(value, raw, _):
            if value[0] in "13" and not _base58_ok(value):
                return False
            self.add("wallet", value, place, raw)

        def ipv6(value, raw, _):
            return len(value) > 2 and self.ip(value, place, raw)

        def ipv4(value, raw, match):
            if _VERSION_BEFORE.search(match.string, max(0, match.start() - 12), match.start()):
                self.add("ipv4", value, place, raw, REJECTED, "version or section number")
            else:
                self.ip(value, place, raw)

        def hash_value(value, raw, match):
            if text.in_address(*match.span()):
                self.add(_HASH_KINDS[len(value)], value.lower(), place, raw, REJECTED, "inside a URL")
            else:
                self.add(_HASH_KINDS[len(value)], value.lower(), place, raw)

        def domain(value, raw, _):
            ending = value.rsplit(".", 1)[1]
            if ending.lower() in _FILE_EXT:
                self.add("filename", value, place, raw)
            elif not (ending[0].isupper() and not value.isupper()):  # "the end.It works"
                self.host(value, place, raw)

        for rx, handle in (
            (_MESSAGE_ID, message_id), (_URL, url),
            (_EMAIL, lambda v, r, _: self.email(v, place, r, in_text=True)),
            (_SSDEEP, lambda v, r, _: self.add("ssdeep", v, place, r)),
            (_CVE, lambda v, r, _: self.add("cve", v.upper(), place, r)),
            (_IBAN, iban), (_WALLET, wallet),
            (_PHONE, lambda v, r, _: self.phone(v, place, r)),
            (_IPV6, ipv6), (_IPV4, ipv4),
            (_HASH, hash_value),
            (_DOMAIN, domain),
        ):
            text.take(rx, handle, self.late)

    def markup(self, source, text_place):
        parser = _Markup()
        try:
            parser.feed(source)
            parser.close()
        except Exception as exc:  # noqa: BLE001  # hostile markup must not stop the rest
            logger.warning("markup not fully read (%s)", type(exc).__name__)
        base = _link(parser.base, "")
        for place, value in parser.targets:
            if self.late():
                return
            target = _link(value, base)
            lower = target.lower()
            if lower.startswith(("http://", "https://", "www.")):
                self.url(target, place, value)
            elif lower.startswith("mailto:"):
                for address in unquote(target[7:].split("?")[0]).split(",")[:MAX_ADDRESSES]:
                    if _EMAIL.fullmatch(address.strip()):
                        self.email(address.strip(), place, value)
            elif lower.startswith("tel:"):
                self.phone(target[4:], place, value)
        # script is code, full of dotted names: only its addresses are read
        for match in _URL.finditer("\n".join(parser.scripts).replace("\\/", "/")):
            if self.late():
                return
            self.urls(match.group(), text_place, match.group())
        for value in parser.other:
            for match in _HASH_ANYWHERE.finditer(value):
                found = match.group().lower()
                self.add(_HASH_KINDS[len(found)], found, text_place, found, REJECTED, "in HTML markup")
        self.text(html_to_visible(source).visible, text_place)

    # ── the mail ──────────────────────────────────────────────────────────

    def headers(self, message):
        def values(name):
            return [_header(value) for key, value in message.raw_items() if key.lower() == name][:MAX_ADDRESSES]

        for subject in values("subject"):
            self.add("subject", subject.strip()[:2048], "subject", subject)
            self.text(subject, "subject")
        for name in ("from", "reply-to", "return-path", "sender"):
            for value in values(name):
                self.sender(value, name)
        for name in ("received", "x-originating-ip"):
            for line in values(name):
                line = line.replace("IPv6:", " ")
                for rx in (_IPV4, _IPV6):
                    for match in rx.finditer(line):
                        if len(match.group()) > 2:  # recorded only: a mail passes several, and they can be forged
                            self.ip(match.group(), name, match.group(), RECORD)
        for agent in values("user-agent") + values("x-mailer"):
            self.add("user_agent", agent.strip()[:2048], "user-agent", agent)
        for message_id in values("message-id"):
            self.add("message_id", message_id.strip()[:2048], "message-id", message_id)

    def sender(self, value, place):
        """Read by hand: the standard parsers lose the real address of a broken or spoofed header."""
        value = re.sub(r"\([^()<>@]*\)", "", value)  # comments
        value = re.sub(r"\s*@\s*", "@", value)
        bracketed = []
        for match in reversed(list(_BRACKETED.finditer(value))):  # the address proper comes last
            address = _mailbox(match.group(1))
            if address and len(bracketed) < MAX_ADDRESSES:
                bracketed.append(address)
                self.email(address, place, match.group(1), with_domain=True)
        for number, match in enumerate(_HEADER_ADDRESS.finditer(value)):
            if number == MAX_ADDRESSES:
                break
            address = _mailbox(match.group())
            if not address or any(a.endswith(address) for a in bracketed):
                continue
            follows = re.compile(r"[^,<]*<([^<>]*@[^<>]*)>").match(value, match.end())
            if follows and _mailbox(follows.group(1)):
                self.add("email", address.lower(), place, address, RECORD, "in the sender name")
            else:
                self.email(address, place, address, with_domain=True)
        display, angle, _ = value.partition("<")
        if place == "from" and angle and display.strip(' "\''):
            self.add("display_name", display.strip(' "\'')[:2048], place, display)

    def eml(self, data):
        """A mail inside the mail: its sender and subject count like the outer ones."""
        message = message_from_bytes(self.take_chars(data))
        self.headers(message)
        self.queue.append((message, True))

    def calendar(self, data):
        invite = parse_ics(data)  # its own cap of 50 links is made up for by reading the URL lines below
        for address in invite.urls:
            self.url(address, "calendar", address)
        for address in invite.emails:
            self.email(address, "calendar", address)
        unfolded = re.sub(r"\r?\n[ \t]", "", self.take_chars(data).decode("utf-8", errors="replace"))
        written = [line.partition(":")[2] for line in unfolded.splitlines()
                   if line.upper().startswith(("DESCRIPTION", "LOCATION", "SUMMARY", "COMMENT", "URL"))]
        self.text(re.sub(r"\\[nN]|\\(?=[,;\\])", " ", "\n".join(written)), "calendar")

    def content(self, data, name, mime, charset, place, budget):
        """One part, or one member of an archive (``budget`` None: already unpacked)."""
        if self.late():
            return
        lower = name.lower()
        calendar = mime in ("text/calendar", "application/ics") or (lower.endswith(".ics")
                                                                     and not mime.startswith("text/"))
        if calendar and b"BEGIN:VCALENDAR" in data[:4096].upper():
            self.calendar(data)
            return
        if lower.endswith(".eml") and not mime.startswith("text/"):
            self.eml(data)
            return
        is_markup = (mime in ("text/html", "image/svg+xml") or lower.endswith((".html", ".htm", ".xhtml", ".svg"))
                     or (not mime.startswith("text/") and _MARKUP_HEAD.search(data[:2048])))
        if budget is not None and archive_kind(data, lower):
            unpacked = unpack(data, name, [], budget)
            for member in unpacked.unopened:
                self.add("filename", member, "attachment-name", member)
            for member, inner in unpacked.files:
                self.add("filename", member, "attachment-name", member)
                try:
                    self.content(inner, member, "", None, "attachment", None)
                except Exception as exc:  # noqa: BLE001  # one broken member must not lose the others
                    logger.warning("archive member not read (%s)", type(exc).__name__)
        # a text part is read whatever it also looks like: an archive mark must not hide it
        if not (is_markup or mime.startswith(("text/", "message/")) or lower.endswith((".txt", ".csv"))):
            return
        data = self.take_chars(data)
        readings = [_decode(data, charset)]
        if data[:2] in (b"\xff\xfe", b"\xfe\xff"):  # a browser believes the mark, a mail client the charset
            readings.append(data.decode("utf-16", errors="replace"))
        for text in readings:
            if is_markup:
                self.markup(text, "html" if place == "text" else place)
            else:
                self.text(text, place)

    def part(self, part, attached, budget):
        # the parameter parsers of the standard library are quadratic on a huge header
        part._headers = [(key, value[:MAX_HEADER]) for key, value in part._headers]
        mime = part.get_content_type()
        if part.is_multipart():
            children = part.get_payload()
            if mime == "message/rfc822":
                if str(part.get("content-transfer-encoding", "")).strip().lower() == "base64":
                    try:
                        inner = base64.b64decode(str(children[0].get_payload()).encode("ascii", "ignore"))
                    except ValueError:
                        inner = b""
                    if re.match(rb"\s*[A-Za-z0-9-]+:", inner):  # else the label is false
                        self.eml(inner)
                        return
                attached = True
                for child in children:
                    self.headers(child)
            self.queue.extend((child, attached) for child in children)
            return
        name = _header(part.get_filename() or "")
        if name:
            self.add("filename", name, "attachment-name", name)
        attached = attached or bool(name) or part.get_content_disposition() == "attachment"
        found = (part.get_payload(decode=True) or b"", name, mime, part.get_content_charset(),
                 "attachment" if attached else "text", budget)
        if attached:
            self.later.append(found)
        else:
            self.content(*found)

    def mail(self, raw_mail):
        try:
            message = message_from_bytes(raw_mail)
        except Exception as exc:  # noqa: BLE001  # nesting too deep to parse: headers and the bytes as text
            logger.warning("mail not parsed (%s)", type(exc).__name__)
            self.truncated = True
            self.headers(BytesHeaderParser().parsebytes(raw_mail))
            self.text(self.take_chars(raw_mail).decode("utf-8", errors="replace"), "text")
            return
        self.headers(message)
        budget = Budget()
        self.queue.append((message, False))
        while (self.queue or self.later) and not self.late():
            try:
                if self.queue:
                    self.part(*self.queue.popleft(), budget)
                else:
                    self.content(*self.later.popleft())
            except Exception as exc:  # noqa: BLE001  # one broken part must not lose the others
                logger.warning("mail part not read (%s)", type(exc).__name__)


class _Markup(HTMLParser):
    """The addresses markup points at, by kind of place, script text, and every other attribute and style text."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.targets: list[tuple[str, str]] = []
        self.scripts: list[str] = []
        self.other: list[str] = []
        self.base = ""
        self._inside = ""

    def handle_starttag(self, tag, attrs):
        self._inside = tag
        values = {}
        for name, value in attrs:
            values.setdefault(name, value or "")  # a browser takes the first of two
        places = {"background": "image"}
        if tag in ("a", "area"):
            places.update({"href": "link", "xlink:href": "link"})
        elif tag == "base":
            self.base = self.base or values.get("href", "")
        elif tag == "form":
            places["action"] = "form"
        elif tag in ("button", "input"):
            places.update({"formaction": "form", "src": "image"})
        elif tag in ("iframe", "frame", "embed"):
            places["src"] = "frame"
        elif tag == "object":
            places["data"] = "frame"
        elif tag in ("img", "image"):  # image: SVG
            places.update({"src": "image", "href": "image", "xlink:href": "image"})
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
        if tag == self._inside:
            self._inside = ""

    def handle_data(self, data):
        if self._inside == "script":
            self.scripts.append(data)
        elif self._inside == "style":
            self.targets += [("css", found) for found in _CSS_URL.findall(data)]
            self.other.append(_CSS_URL.sub(" ", data))


def extract(raw_mail: bytes, *, own_domains=(), allowed=lambda kind, value: False, qr_texts=()) -> Result:
    """``allowed(kind, value)``: True for a value the caller's allow lists name."""
    extractor = _Extractor(own_domains, allowed)
    try:
        extractor.mail(raw_mail)
    except Exception as exc:  # noqa: BLE001  # hostile input gives what was read so far
        logger.warning("mail not fully read (%s)", type(exc).__name__)
    for text in qr_texts:
        try:
            extractor.text(text, "qr")
        except Exception as exc:  # noqa: BLE001
            logger.warning("QR text not read (%s)", type(exc).__name__)

    # analyzed values first; within that the places take turns, so one flooded place cannot push out the others
    turns: dict[tuple[str, str], int] = {}
    ranked = []
    for finding in extractor.found.values():
        group = (finding.decision, finding.place)
        turns[group] = turns.get(group, -1) + 1
        ranked.append(((_RANK[finding.decision], turns[group], _PLACE_ORDER.get(finding.place, 99)), finding))
    findings = [finding for _, finding in sorted(ranked, key=lambda pair: pair[0])]
    values = list(dict.fromkeys((f.kind, f.value) for f in findings))
    kept = set(values[:MAX_VALUES])
    dropped = len(values) - len(kept)
    if dropped:
        logger.warning("%d values over the limit of %d were dropped", dropped, MAX_VALUES)
    return Result([f for f in findings if (f.kind, f.value) in kept], dropped, extractor.truncated)
