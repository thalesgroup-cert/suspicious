"""Read an iCalendar (.ics) invitation as what it is: attacker-controlled text with links and people in it.

A calendar invite carries its payload in properties a mail reader never shows as body text: LOCATION and DESCRIPTION (links to a
fake meeting or login page), URL, the conference-link extensions, ORGANIZER and ATTENDEE. This reads those, tolerantly: folded
lines, parameters, quoted parameter values, escaped characters, input capped. It never raises.

This is the feeder's copy of ``Suspicious/Suspicious/common/calendar_text.py`` (the feeder has its own image and cannot import the
backend). When you change one, change the other: both have the same tests.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

MAX_BYTES = 512 * 1024
MAX_URLS = 50
_URL = re.compile(r"https?://[^\s<>\"'\\)\]]+", re.IGNORECASE)
_TRAILING = ".,;:!?"
_TEXT_PROPS = ("SUMMARY", "DESCRIPTION", "LOCATION", "URL", "COMMENT", "X-ALT-DESC")
_URL_PROPS = ("URL", "X-GOOGLE-CONFERENCE", "X-MICROSOFT-SKYPETEAMSMEETINGURL", "X-MICROSOFT-ONLINEMEETINGEXTERNALLINK",
              "CONFERENCE", "ATTACH")
_UNFOLD = re.compile(r"\r?\n[ \t]")
_ESCAPES = re.compile(r"\\([nN,;\\])")


@dataclass
class Invite:
    summary: str = ""
    organizer: str = ""
    attendees: list[str] = field(default_factory=list)
    when: str = ""
    location: str = ""
    description: str = ""
    urls: list[str] = field(default_factory=list)
    emails: list[str] = field(default_factory=list)

    @property
    def empty(self) -> bool:
        return not (self.summary or self.organizer or self.location or self.description or self.urls or self.attendees)


def _unescape(value: str) -> str:
    return _ESCAPES.sub(lambda m: "\n" if m.group(1) in "nN" else m.group(1), value)


def _split(line: str) -> tuple[str, str, str]:
    """(NAME, parameters, value) of a content line; a colon inside a quoted parameter value is not the separator."""
    in_quotes = False
    for i, ch in enumerate(line):
        if ch == '"':
            in_quotes = not in_quotes
        elif ch == ":" and not in_quotes:
            head, value = line[:i], line[i + 1:]
            name, _, params = head.partition(";")
            return name.strip().upper(), params, value
    return "", "", ""


def _address(value: str, params: str) -> str:
    """A person as 'Name <address>' from a mailto: value and its CN parameter."""
    address = re.sub(r"^mailto:", "", value.strip(), flags=re.IGNORECASE).strip()
    cn = re.search(r'CN=("([^"]*)"|[^;:]*)', params, re.IGNORECASE)
    name = (cn.group(2) if cn and cn.group(2) is not None else (cn.group(1) if cn else "")).strip()
    return f"{name} <{address}>" if name and address else (address or name)


def _urls_in(text: str) -> list[str]:
    return [u.rstrip(_TRAILING) for u in _URL.findall(text)]


def parse_ics(raw: bytes | str | None) -> Invite:
    """The invitation(s) of an iCalendar body, merged into one Invite. Garbage in gives an empty Invite."""
    invite = Invite()
    try:
        text = raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else (raw or "")
        text = _UNFOLD.sub("", text[:MAX_BYTES])
        seen_urls: dict[str, None] = {}
        seen_mail: dict[str, None] = {}
        for line in text.splitlines():
            name, params, value = _split(line)
            if not name:
                continue
            if name == "SUMMARY" and not invite.summary:
                invite.summary = _unescape(value).strip()
            elif name == "LOCATION" and not invite.location:
                invite.location = _unescape(value).strip()
            elif name in ("DESCRIPTION", "X-ALT-DESC") and not invite.description:
                invite.description = _unescape(re.sub(r"<[^>]+>", " ", value) if name == "X-ALT-DESC" else value).strip()
            elif name == "DTSTART" and not invite.when:
                invite.when = value.strip()
            elif name == "ORGANIZER" and not invite.organizer:
                invite.organizer = _address(value, params)
            elif name == "ATTENDEE":
                person = _address(value, params)
                if person and person not in invite.attendees and len(invite.attendees) < 50:
                    invite.attendees.append(person)
            if name in ("ORGANIZER", "ATTENDEE"):
                for mail in re.findall(r"[\w.+'-]+@[\w-]+(?:\.[\w-]+)+", value):
                    seen_mail.setdefault(mail.lower())
            if name in _TEXT_PROPS or name in _URL_PROPS:
                for url in _urls_in(_unescape(value)):
                    seen_urls.setdefault(url)
                if name in _URL_PROPS and re.match(r"https?://", value.strip(), re.IGNORECASE):
                    seen_urls.setdefault(value.strip())
        invite.urls = list(seen_urls)[:MAX_URLS]
        invite.emails = list(seen_mail)[:100]
    except Exception:  # noqa: BLE001 -- hostile input is an empty invite, never an error
        return Invite()
    return invite


def render(invite: Invite) -> str:
    """The invitation as the plain text a reader of the mail would have: one labelled line per field."""
    lines = ["Calendar invitation"]
    for label, value in (("Subject", invite.summary), ("Organizer", invite.organizer),
                         ("Attendees", ", ".join(invite.attendees[:10])), ("When", invite.when),
                         ("Where", invite.location), ("Details", invite.description)):
        if value:
            lines.append(f"{label}: {value}")
    return "\n".join(lines) if len(lines) > 1 else ""
