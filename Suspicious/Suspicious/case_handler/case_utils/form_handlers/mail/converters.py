import logging
import os
from email.message import EmailMessage
import extract_msg

from common.mail_limits import oversized_headers

logger = logging.getLogger(__name__)

# Headers copied from the .msg's own transport headers when it carries them (an .msg made by Exchange often does).
_KEPT_HEADERS = ("Date", "Message-ID", "Reply-To")


def _original_header(msg, name: str) -> str:
    """A header of the original mail as stored in the .msg (PR_TRANSPORT_MESSAGE_HEADERS), or "" when there is none."""
    try:
        header = getattr(msg, "header", None)
        return str(header.get(name) or "") if header is not None else ""
    except Exception:  # noqa: BLE001 (a damaged header block must not stop the conversion)
        return ""


def _sender(msg) -> str:
    """The sender with an address if any source has one: the original From header, then what the .msg says, else a bare name.

    For a sender inside Exchange ``msg.sender`` is often only a display name; the SMTP address is in the transport headers."""
    candidates = [_original_header(msg, "From"), getattr(msg, "sender", "") or "", getattr(msg, "senderEmail", "") or ""]
    return next((c for c in candidates if "@" in c), next((c for c in candidates if c), ""))


def oversized_msg_headers(msg_path: str) -> bytes | None:
    """The header block of an .msg whose stored headers or address fields are over the limits, else None. Read before
    converting: the conversion parses them in full."""
    try:
        msg = extract_msg.openMsg(msg_path)
    except Exception:  # noqa: BLE001 (the conversion reports an unreadable file)
        return None
    try:
        lines = [str(getattr(msg, "headerText", "") or "").replace("\r\n", "\n").strip()]
        for name, field in (("From", "sender"), ("To", "to"), ("Cc", "cc"), ("Subject", "subject")):
            value = " ".join(str(getattr(msg, field, "") or "").split())
            lines.append(f"{name}: {value}")
    finally:
        msg.close()
    block = ("\n".join(line for line in lines if line) + "\n\n").encode("utf-8", "replace")
    return block if oversized_headers(block) else None


def convert_msg_to_eml(msg_path: str, eml_path: str = None) -> str:
    """
    Convert an .msg to .eml file, while keeping body, headers and attachments.
    Args:
        msg_path (str): Source Path of .msg file.
        eml_path (str, optional): Destination Path for .eml, if empty same name as the original.
    Returns:
        str: Full path of the generated .eml file
    """
    msg = extract_msg.Message(msg_path)
    msg_sender = _sender(msg)
    msg_to = msg.to or ""
    msg_cc = msg.cc or ""
    msg_subject = msg.subject or ""
    msg_body = msg.body or ""

    email_msg = EmailMessage()
    email_msg['From'] = msg_sender
    email_msg['To'] = msg_to
    if msg_cc:
        email_msg['Cc'] = msg_cc
    email_msg['Subject'] = msg_subject
    for name in _KEPT_HEADERS:
        value = _original_header(msg, name)
        if value:
            try:
                email_msg[name] = value
            except ValueError:  # a header the mail library refuses (a line break inside it): leave it out
                logger.warning("Skipping header %s of the .msg: not a valid header value", name)
    email_msg.set_content(msg_body)

    for att in msg.attachments:
        filename = att.longFilename or att.shortFilename or "attachment"
        email_msg.add_attachment(att.data, maintype='application', subtype='octet-stream', filename=filename)

    if eml_path is None:
        base = os.path.splitext(msg_path)[0]
        eml_path = f"{base}.eml"

    with open(eml_path, 'wb') as f:
        f.write(email_msg.as_bytes())

    return eml_path
