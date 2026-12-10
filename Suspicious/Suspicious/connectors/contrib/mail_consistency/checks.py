"""Facts about whether a mail's sender fits the conversation it sits in, as points. Pure: no network, no database.

Four checks, all aimed at conversation hijacking. An attacker replies from a look-alike domain and pastes the real history
in, or hides the look-alike only in the Reply-To (the domains of the people in the quoted history are compared with the
sender's domain and the Reply-To, using the look-alike rules of the domain analysis). Or the attacker fakes a conversation:
a header block pasted into a mail that has no thread headers, or a mail the sender addresses only to themselves, with the
real recipients hidden, carrying a quoted history and a link that nothing in that history mentions.

The points are a starting proposal, to be checked against real mail in log mode before anything counts. A fact is never
a reason to call a mail safe; saying nothing means only that these checks found nothing.
"""
from __future__ import annotations

import fnmatch
import html.parser
import re
from dataclasses import dataclass
from email.utils import getaddresses
from urllib.parse import urlsplit

from connectors.contrib.domain_intel.names import find_lookalike, registrable

from . import thread
from .directory import normal_name

GROUP_CAPS = {"thread": 15, "reply_to": 12, "history": 10, "self_reply": 12, "identity": 10, "attachment": 12}
_HOW = {
    "other_tld": "the same name on another extension",
    "lookalike_characters": "the same name written with look-alike characters",
    "close_spelling": "a name one or two letters away",
    "contains_company_name": "a name that contains the other",
}


# The same name on another extension is common in real threads (a company on .com and .fr: 10 of 12 flags in a probe of
# 18 well-known sibling pairs), so it is recorded for review but counts for little, unlike look-alike characters or a letter off.
_THREAD_POINTS = {"other_tld": 3, "lookalike_characters": 12, "close_spelling": 12, "contains_company_name": 8}
_REPLY_TO_POINTS = {"other_tld": 3, "lookalike_characters": 10, "close_spelling": 10, "contains_company_name": 6}


@dataclass(frozen=True)
class Fact:
    key: str
    group: str
    points: int
    note: str


def _domain(address: str) -> str | None:
    """The registered domain of an address, or None when it is not one."""
    host = (address or "").rpartition("@")[2].strip().strip(">").lower()
    reg = registrable(host) if host and "." in host else None
    return reg.domain if reg else None


def _participant_domains(participants, skip: str | None = None) -> dict[str, str]:
    """Registered domain -> one address that uses it, for the people of the quoted history."""
    out: dict[str, str] = {}
    for p in participants:
        domain = _domain(p.address)
        if domain and domain != skip:
            out.setdefault(domain, p.address)
    return out


def thread_lookalike(sender: str, participants) -> list[Fact]:
    """The sender's domain is a near-miss of a domain that took part in the quoted conversation, and is not one of them."""
    mine = _domain(sender)
    if not mine:
        return []
    domains = _participant_domains(participants)
    if not domains:
        return []
    # find_lookalike says nothing when the sender's domain is itself one of these, so a conversation member is never flagged
    found = find_lookalike(mine, list(domains))
    if not found:
        return []
    return [Fact("thread_lookalike", "thread", _THREAD_POINTS[found.kind],
                 f"The sender's domain {mine} looks like {found.company}, which took part in the quoted conversation "
                 f"({_HOW[found.kind]}).")]


def reply_to_lookalike(sender: str, reply_to, participants) -> list[Fact]:
    """A Reply-To domain that imitates the sender's domain or a quoted participant's, while being neither."""
    mine = _domain(sender)
    domains = _participant_domains(participants)
    targets = ({mine} if mine else set()) | set(domains)  # a Reply-To that is one of these is a member, not a look-alike
    facts, seen = [], set()
    for address in reply_to or ():
        domain = _domain(address)
        if not domain or domain in seen:
            continue
        seen.add(domain)
        found = find_lookalike(domain, sorted(targets))
        if found:
            facts.append(Fact("reply_to_lookalike", "reply_to", _REPLY_TO_POINTS[found.kind],
                              f"Replies go to {domain}, which looks like {found.company} ({_HOW[found.kind]}), "
                              f"not to the sender's own domain."))
    return facts


_REPLY_PREFIX = re.compile(r"^\s*(?:re|r|aw|sv)\s*(?:\[\d+\])?\s*:", re.IGNORECASE)
# A forward does not carry thread headers in most mail clients, so a pasted header block is normal there.
_FORWARD_PREFIX = re.compile(r"^\s*(?:fwd?|tr|i|rv|wg|inoltro|reenviado|transf[eé]r[eé])\s*(?:\[\d+\])?\s*:", re.IGNORECASE)
_URL = re.compile(r"https?://[^\s<>\"')\]]{1,2000}", re.IGNORECASE)


def _machine_mail(msg) -> bool:
    """Bounces, calendar mail, attached messages, auto-generated mail and list mail: pasted headers are normal there."""
    if msg.get_content_type() == "multipart/report":
        return True
    if any(part.get_content_type() in ("text/calendar", "message/rfc822", "message/delivery-status") for part in msg.walk()):
        return True
    if str(msg.get("Auto-Submitted", "no")).strip().lower() not in ("", "no"):
        return True
    return bool(msg.get("List-Id")) or str(msg.get("Return-Path", "x")).strip() == "<>"


def fake_history(history: thread.History, subject: str, threaded: bool) -> list[Fact]:
    """A header block (From, Sent, To, Subject) pasted into the body of a mail that has no thread headers, and is not a
    forward: the "earlier message" was typed or pasted, not carried by a mail client."""
    if threaded or "header_block" not in history.markers or "forward" in history.markers or _FORWARD_PREFIX.match(subject or ""):
        return []
    if len(history.current) + 100 >= len(history.quoted):
        return []  # a long new text above a short quote: an ordinary answer
    reply = bool(_REPLY_PREFIX.match(subject or ""))
    return [Fact("fake_history", "history", 8 if reply else 6,
                 "The text pastes an earlier message (From, Sent, To, Subject) but the mail has no thread headers"
                 + (", although its subject says it is a reply." if reply else "."))]


def _link_domain(url: str) -> str | None:
    host = (urlsplit(url).hostname or "").lower()
    if not host:
        return None
    reg = registrable(host) if "." in host else None
    return reg.domain if reg else host  # an address, or a name with no registered part, stands for itself


class _Hrefs(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.found: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag == "a" and len(self.found) < 50:
            href = dict(attrs).get("href") or ""
            if href.lower().startswith(("http://", "https://")):
                self.found.append(href)


def _hrefs(msg) -> list[str]:
    for part in msg.walk():
        if part.get_content_type() == "text/html":
            try:
                parser = _Hrefs()
                parser.feed(part.get_content() if hasattr(part, "get_content") else (part.get_payload(decode=True) or b"").decode("utf-8", "replace"))
                return parser.found
            except Exception:  # noqa: BLE001 -- hostile markup must not stop the mail from being read
                return []
    return []


def self_reply(sender: str, to, cc, reply_to, history: thread.History, current_links, quoted_links, hrefs=()) -> list[Fact]:
    """The sender is the only visible recipient (the real ones are hidden), the mail carries a quoted history, and its first
    link goes somewhere that the sender, the Reply-To and the quoted history never mention."""
    mine = _domain(sender)
    if not mine or len(list(to)) != 1 or list(cc) or list(to)[0].lower() != sender.lower() or not history.has_history:
        return []
    first = next(filter(None, map(_link_domain, [*current_links, *(hrefs[:1] if not current_links else ())])), None)
    if not first:
        return []
    known = {mine, *filter(None, map(_domain, reply_to or ())), *filter(None, map(_link_domain, quoted_links))}
    if first in known:
        return []
    return [Fact("self_reply", "self_reply", 10,
                 f"The mail is addressed only to its own sender, carries a quoted conversation, and its first link goes to "
                 f"{first}, which neither the sender, the Reply-To nor the quoted conversation mention.")]


# Free mail providers a person can open an account at under any name, in the languages of our mail.
FREE_MAIL = frozenset({
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "hotmail.fr", "hotmail.it", "hotmail.es", "live.com", "msn.com",
    "yahoo.com", "yahoo.fr", "yahoo.it", "yahoo.es", "ymail.com", "icloud.com", "me.com", "aol.com", "proton.me", "protonmail.com",
    "gmx.com", "gmx.net", "gmx.fr", "mail.com", "yandex.com", "zoho.com", "laposte.net", "orange.fr", "free.fr", "wanadoo.fr", "sfr.fr",
    "libero.it", "tiscali.it", "virgilio.it", "alice.it", "terra.es",
})


def _own(own_domains) -> set[str]:
    return {d for d in (_domain("x@" + o) for o in own_domains or ()) if d}


def display_name_of_employee(name: str, address: str, directory, own_domains) -> list[Fact]:
    """The display name is an active employee's, and the address is outside the company. Nothing from the directory is shown."""
    domain = _domain(address)
    if directory is None or not domain or not name:
        return []
    if domain in _own(own_domains):
        return []
    people = directory.employees_named(name)
    if not people or any(address.lower() in (m.lower() for m in p.mails) for p in people):
        return []
    points = 4 + (4 if domain in FREE_MAIL else 0)
    if len(people) >= 3:
        points //= 2  # a common name: many people in the company have it, so many outsiders do too
    return [Fact("display_name_of_employee", "identity", points,
                 f"The sender's name, {name.strip()[:60]}, is the name of an active person in the company directory, but the "
                 f"address is outside the company ({domain}{', a free mail provider' if domain in FREE_MAIL else ''}).")]


def internal_sender(name: str, address: str, directory, own_domains, exceptions=()) -> list[Fact]:
    """The sender uses a company address and the directory disagrees: nobody has it, its owner is no longer active, or the
    display name is not the owner's. Shared and service mailboxes are not people in a directory: ``exceptions`` lists them
    (address patterns, ``*`` allowed). Nothing from the directory is shown, not even the owner's name."""
    domain = _domain(address)
    if directory is None or not domain or domain not in _own(own_domains):
        return []
    if any(fnmatch.fnmatchcase(address.lower(), p.strip().lower()) for p in exceptions or () if p.strip()):
        return []
    found = directory.person_with_address(address)
    if found.status == "absent":
        return [Fact("unknown_internal_sender", "identity", 4,
                     f"The sender uses a company domain, but no person in the company directory has the address {address.strip()[:80]}.")]
    if found.status == "inactive":
        return [Fact("former_employee_sender", "identity", 8,
                     "The sender's address belongs to a person who is no longer active in the company directory.")]
    wanted = normal_name(name)
    if found.status != "active" or wanted is None or any(normal_name(n) == wanted for n in found.names):
        return []  # a name that cannot be judged (one word, digits, an address) is left alone
    return [Fact("directory_name_mismatch", "identity", 3,
                 f"The sender's address belongs to an active person in the company directory, but the display name "
                 f"{name.strip()[:60]} is not theirs.")]


def _addresses(msg, header: str) -> list[str]:
    return [addr for _, addr in getaddresses([str(v) for v in msg.get_all(header, [])]) if addr]


def evaluate(msg, history: thread.History | None = None, directory=None, own_domains=(), internal_check=True,
             internal_exceptions=(), attachment_check=True) -> list[Fact]:
    """Every fact the checks find in a message object (either email policy). ``directory`` (see directory.Directory) and
    ``own_domains`` enable the display-name check; without a directory it is skipped."""
    senders = _addresses(msg, "From")
    if not senders:
        return []
    history = history if history is not None else thread.history_of(msg)
    facts = thread_lookalike(senders[0], history.participants) + reply_to_lookalike(
        senders[0], _addresses(msg, "Reply-To"), history.participants)
    sender_name = next((n for n, _ in getaddresses([str(v) for v in msg.get_all("From", [])]) if n), "")
    facts += display_name_of_employee(sender_name, senders[0], directory, own_domains)
    if internal_check:
        facts += internal_sender(sender_name, senders[0], directory, own_domains, internal_exceptions)
    if not _machine_mail(msg):
        threaded = bool(str(msg.get("In-Reply-To", "")).strip() or str(msg.get("References", "")).strip())
        facts += fake_history(history, str(msg.get("Subject", "")), threaded)
        facts += self_reply(senders[0], _addresses(msg, "To"), _addresses(msg, "Cc"), _addresses(msg, "Reply-To"), history,
                            _URL.findall(history.current)[:20], _URL.findall(history.quoted)[:50], _hrefs(msg))
        if attachment_check:
            from . import attachment_facts  # not at the top: it needs Fact from this module
            facts += attachment_facts.attachment_facts(msg, history, own_domains)
    return facts


def total(facts: list[Fact]) -> int:
    """The points of a set of facts: each group counts up to its cap, so correlated facts count once."""
    sums: dict[str, int] = {}
    for f in facts:
        sums[f.group] = sums.get(f.group, 0) + f.points
    return sum(min(v, GROUP_CAPS.get(g, 6)) for g, v in sums.items())
