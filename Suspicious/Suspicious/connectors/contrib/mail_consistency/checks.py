"""Facts about whether a mail's sender fits the conversation it sits in, as points. Pure: no network, no database.

Two checks so far, both aimed at conversation hijacking: an attacker replies from a look-alike domain and pastes the real
history in, or hides the look-alike only in the Reply-To. The domains of the people in the quoted history are compared
with the sender's domain (and with the Reply-To) using the same look-alike rules as the domain analysis.

The points are a starting proposal, to be checked against real mail in log mode before anything counts. A fact is never
a reason to call a mail safe; saying nothing means only that these checks found nothing.
"""
from __future__ import annotations

from dataclasses import dataclass
from email.utils import getaddresses

from connectors.contrib.domain_intel.names import find_lookalike, registrable

from . import thread

GROUP_CAPS = {"thread": 15, "reply_to": 12}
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


def _addresses(msg, header: str) -> list[str]:
    return [addr for _, addr in getaddresses([str(v) for v in msg.get_all(header, [])]) if addr]


def evaluate(msg, history: thread.History | None = None) -> list[Fact]:
    """Every fact the checks find in a message object (either email policy)."""
    senders = _addresses(msg, "From")
    if not senders:
        return []
    history = history if history is not None else thread.history_of(msg)
    return thread_lookalike(senders[0], history.participants) + reply_to_lookalike(
        senders[0], _addresses(msg, "Reply-To"), history.participants)


def total(facts: list[Fact]) -> int:
    """The points of a set of facts: each group counts up to its cap, so correlated facts count once."""
    sums: dict[str, int] = {}
    for f in facts:
        sums[f.group] = sums.get(f.group, 0) + f.points
    return sum(min(v, GROUP_CAPS.get(g, 6)) for g, v in sums.items())
