"""Size limits on mail headers, checked before any full parse.

A mail over the limit is replaced by a small stand-in that keeps the original as an opaque attachment. Standard
library only: the email feeder holds a copy of this file.
"""
import base64
import email
import email.errors
import email.policy
import quopri
import re
from email.header import decode_header, make_header
from email.message import EmailMessage
from email.utils import parseaddr

MAX_HEADER = 16 * 1024
LONG_HEADER = 2 * 1024
MAX_LONG_TOTAL = 64 * 1024
MAX_TOTAL = 128 * 1024
MAX_ADDRESS_TOTAL = 32 * 1024  # address lists are the slowest headers to parse
REPORT_FACTOR = 4  # the attached mails of one report may use this many times the limits of one mail
MAX_DEPTH = 5
MAX_FIELD = 500
ADDRESS_HEADERS = {p + n for p in ("", "resent-") for n in ("from", "sender", "reply-to", "to", "cc", "bcc")}
_LIMITS = (MAX_LONG_TOTAL, MAX_TOTAL, MAX_ADDRESS_TOTAL)
_AS_IS = email.policy.compat32.clone(max_line_length=0)  # written back without refolding
ORIGINAL_NAME = "original-mail.bin"
NOT_ANALYZED = "Not analyzed: the mail's headers are too large. Check the original by hand."


class _Over(Exception):
    pass


def _inner(part) -> bytes:
    """The bytes of the mail held by a message/* part, decoded when the part is encoded."""
    child = part.get_payload()[0]
    data = child.as_bytes(policy=_AS_IS)
    if any(isinstance(d, email.errors.MissingHeaderBodySeparatorDefect) for d in child.defects):
        # drop the blank line the writer adds where the encoded text had none
        data = data.replace(b"\n\n", b"\n", 1) if child.keys() else data[1:]
    cte = str(part.get("content-transfer-encoding", "")).strip().lower()
    if cte == "base64":
        return base64.b64decode(data)
    if cte in ("quoted-printable", "quopri"):
        return quopri.decodestring(data)
    return data


def _file_name(part) -> str:
    name = part.get_filename() or ""
    if "=?" in name:
        name = str(make_header(decode_header(name)))
    return name.lower()


def _check(raw: bytes, depth: int, totals: list, attached: bool = True) -> None:
    """``totals`` is [long headers, all headers, address headers]. ``attached`` False leaves attached mails out."""
    if depth > MAX_DEPTH:
        raise _Over
    stack = [(email.message_from_bytes(raw), depth)]
    while stack:
        part, level = stack.pop()
        for name, value in part.raw_items():
            size = len(value)
            if size > LONG_HEADER:
                totals[0] += size
            totals[1] += size
            if name.lower() in ADDRESS_HEADERS:
                totals[2] += size
            if size > MAX_HEADER or any(total > limit for total, limit in zip(totals, _LIMITS)):
                raise _Over
        if part.is_multipart():
            if part.get_content_maintype() != "message":
                stack.extend((child, level) for child in part.get_payload())
                continue
            if not attached:
                continue
            if level + 1 > MAX_DEPTH:
                raise _Over
            if str(part.get("content-transfer-encoding", "")).strip().lower() in ("base64", "quoted-printable",
                                                                                 "quopri"):
                _check(_inner(part), level + 1, totals)
            else:
                stack.extend((child, level + 1) for child in part.get_payload())
        elif attached and _file_name(part).endswith(".eml"):
            _check(part.get_payload(decode=True) or b"", level + 1, totals)


def oversized_headers(raw: bytes) -> bool:
    """True when a header of the mail, or of a mail inside it, is over the limits. A mail the basic parser cannot
    read counts as over."""
    try:
        _check(raw, 0, [0, 0, 0])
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
        sender = str(next((v for k, v in head.raw_items() if k.lower() == "from"), ""))
        if len(sender) <= MAX_FIELD:
            address = parseaddr(sender)[1]
        else:  # a cut address could be another, valid one: only a whole <...> is used
            start = sender.rfind("<")
            end = sender.find(">", start)
            address = sender[start + 1:end] if 0 <= start < end else ""
        subject = _field(head, "subject")
        try:
            subject = str(make_header(decode_header(subject)))
        except Exception:  # noqa: BLE001
            pass
    except Exception:  # noqa: BLE001
        return "", ""
    if len(address) > 254 or not re.fullmatch(r"[!-~]+@[A-Za-z0-9.-]+", address) or any(c in address for c in '"<>,;:\\()[]'):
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


def _attached_mail_parts(message):
    stack = [message]
    while stack:
        part = stack.pop()
        if part.is_multipart():
            if part.get_content_maintype() == "message":
                yield part
            else:
                stack.extend(reversed(part.get_payload()))


def guard_report(raw: bytes) -> bytes:
    """For a mail fetched by the feeder: an attached mail over the limits is replaced by its stand-in, so the reporter
    and the other attached mails are kept. A report whose own headers are over is wrapped whole."""
    if not oversized_headers(raw):
        return raw
    try:
        _check(raw, 0, [0, 0, 0], attached=False)
        report = email.message_from_bytes(raw)
        spent = [0, 0, 0]
        for part in _attached_mail_parts(report):
            inner = _inner(part)
            used = [0, 0, 0]
            try:
                _check(inner, 1, used)
                fits = all(a + b <= REPORT_FACTOR * limit for a, b, limit in zip(spent, used, _LIMITS))
            except Exception:  # noqa: BLE001
                fits = False
            if fits:
                spent = [a + b for a, b in zip(spent, used)]
                continue
            del part["content-transfer-encoding"]
            part.set_payload([email.message_from_bytes(stand_in(inner))])
    except Exception:  # noqa: BLE001
        return wrapped_stand_in(raw)
    return report.as_bytes(policy=_AS_IS)


def _msg_over(msg, depth: int) -> bytes | None:
    text = str(getattr(msg, "headerText", "") or "").replace("\r\n", "\n").strip()
    lines = [text]
    for name, field in (("From", "sender"), ("To", "to"), ("Cc", "cc"), ("Subject", "subject")):
        value = " ".join(str(getattr(msg, field, "") or "").split())
        lines.append(f"{name}: {value}")
    block = ("\n".join(line for line in lines if line) + "\n\n").encode("utf-8", "replace")
    if oversized_headers(block):
        return block
    # converting the file joins the repeated lines of an address header into one
    repeated: dict[str, list[str]] = {}
    for name, value in email.message_from_string(text).raw_items():
        if name.lower() in ADDRESS_HEADERS:
            repeated.setdefault(name.lower(), []).append(str(value))
    for name, values in repeated.items():
        joined = ", ".join(values)
        if len(joined) > MAX_HEADER:
            return f"{name}: {joined}\n\n".encode("utf-8", "replace")
    for attachment in getattr(msg, "attachments", None) or []:
        inner = getattr(attachment, "data", None)
        if not hasattr(inner, "headerText"):
            continue
        if depth >= MAX_DEPTH:
            return ("X-Depth: " + "a" * (MAX_HEADER + 1) + "\n\n").encode()
        if found := _msg_over(inner, depth + 1):
            return found
    return None


def oversized_msg_block(msg) -> bytes | None:
    """For an opened Outlook message and the messages inside it: a header block over the limits when one of them has
    headers over the limits, else None."""
    return _msg_over(msg, 0)


def is_refused_stand_in(raw: bytes) -> bool:
    """A stand-in is known by its attached original being over the limits itself, so a mail that only copies the
    attachment name is analyzed as usual."""
    if ORIGINAL_NAME.encode() not in raw or oversized_headers(raw):
        return False
    return any(
        part.get_filename() == ORIGINAL_NAME and oversized_headers(part.get_payload(decode=True) or b"")
        for part in email.message_from_bytes(raw).walk()
    )
