"""Size limits on mail headers, checked before any full parse.

A mail over the limit is replaced by a small stand-in that keeps the original as an opaque attachment. Standard
library only: the email feeder holds a copy of this file.
"""
import email
import email.policy
import re
from email.header import decode_header, make_header
from email.message import EmailMessage
from email.utils import parseaddr

MAX_HEADER = 16 * 1024
LONG_HEADER = 2 * 1024
MAX_LONG_TOTAL = 64 * 1024
MAX_DEPTH = 5
MAX_FIELD = 500
ORIGINAL_NAME = "original-mail.bin"
NOT_ANALYZED = "Not analyzed: the mail's headers are too large. Check the original by hand."


class _Over(Exception):
    pass


def _check(raw: bytes, depth: int, total: list) -> None:
    if depth > MAX_DEPTH:
        raise _Over
    stack = [(email.message_from_bytes(raw), depth)]
    while stack:
        part, level = stack.pop()
        for _, value in part.raw_items():
            size = len(value)
            if size > LONG_HEADER:
                total[0] += size
            if size > MAX_HEADER or total[0] > MAX_LONG_TOTAL:
                raise _Over
        if part.is_multipart():
            inner = level + (part.get_content_maintype() == "message")
            if inner > MAX_DEPTH:
                raise _Over
            stack.extend((child, inner) for child in part.get_payload())
        elif (part.get_filename() or "").lower().endswith(".eml"):
            _check(part.get_payload(decode=True) or b"", level + 1, total)


def oversized_headers(raw: bytes) -> bool:
    """True when a header of the mail, or of a mail inside it, is over the limits. A mail the basic parser cannot
    read counts as over."""
    try:
        _check(raw, 0, [0])
    except Exception:  # noqa: BLE001 -- unreadable is refused, never passed on
        return True
    return False


def _field(message, name: str) -> str:
    value = next((v for k, v in message.raw_items() if k.lower() == name), "")
    return str(value)[:MAX_FIELD]


def _clean(text: str) -> str:
    return " ".join(re.sub(r"[\x00-\x1f\x7f]", " ", text).split())[:MAX_FIELD]


def _sender_and_subject(raw: bytes) -> tuple[str, str]:
    try:
        head = email.message_from_bytes(raw.split(b"\r\n\r\n" if b"\r\n\r\n" in raw else b"\n\n", 1)[0])
        address = parseaddr(_field(head, "from"))[1]
        subject = _field(head, "subject")
        try:
            subject = str(make_header(decode_header(subject)))
        except Exception:  # noqa: BLE001
            pass
    except Exception:  # noqa: BLE001
        return "", ""
    if not re.fullmatch(r"[!-~]+@[A-Za-z0-9.-]+", address) or any(c in address for c in '"<>,;:\\()[]'):
        address = ""
    return address, _clean(subject.encode("utf-8", "replace").decode())


def _message(raw: bytes) -> EmailMessage:
    address, subject = _sender_and_subject(raw)
    message = EmailMessage()
    message["From"] = address or "unknown@unknown.invalid"
    message["Subject"] = subject or "(subject not read)"
    message.set_content(NOT_ANALYZED + "\n")
    return message


def stand_in(raw: bytes, keep: tuple[str, bytes] | None = None) -> bytes:
    """``raw`` is the mail, or for an Outlook file its headers, with the file itself passed in ``keep``."""
    message = _message(raw)
    for name, data in [(ORIGINAL_NAME, raw), *([keep] if keep else [])]:
        message.add_attachment(data, maintype="application", subtype="octet-stream", filename=name)
    return message.as_bytes()


def wrapped_stand_in(raw: bytes) -> bytes:
    """For a reporter's own mail over the limit: the reporter's mail carrying the stand-in, so it is handled as a
    report rather than as a mail with nothing attached."""
    wrapper = _message(raw)
    wrapper.add_attachment(email.message_from_bytes(stand_in(raw), policy=email.policy.default))
    return wrapper.as_bytes()


def guard(raw: bytes, wrap: bool = False) -> bytes:
    """The mail itself when its headers are within the limits, else its stand-in."""
    if not oversized_headers(raw):
        return raw
    return wrapped_stand_in(raw) if wrap else stand_in(raw)


def oversized_msg_block(msg) -> bytes | None:
    """For an opened Outlook message: its stored headers and address fields as a header block when they are over the
    limits, else None."""
    lines = [str(getattr(msg, "headerText", "") or "").replace("\r\n", "\n").strip()]
    for name, field in (("From", "sender"), ("To", "to"), ("Cc", "cc"), ("Subject", "subject")):
        value = " ".join(str(getattr(msg, field, "") or "").split())
        lines.append(f"{name}: {value}")
    block = ("\n".join(line for line in lines if line) + "\n\n").encode("utf-8", "replace")
    return block if oversized_headers(block) else None


def is_refused_stand_in(raw: bytes) -> bool:
    """A stand-in is known by its attached original being over the limits itself, so a mail that only copies the
    attachment name is analyzed as usual."""
    if ORIGINAL_NAME.encode() not in raw or oversized_headers(raw):
        return False
    return any(
        part.get_filename() == ORIGINAL_NAME and oversized_headers(part.get_payload(decode=True) or b"")
        for part in email.message_from_bytes(raw).walk()
    )
