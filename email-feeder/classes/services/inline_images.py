"""``data:`` images in a mail's HTML become inline attachments: many mail clients do not show ``data:``.

The backend has the same function (score_process/score_utils/send_mail/inline_images.py).
"""
from __future__ import annotations

import base64
import binascii
import email.mime.image
import hashlib
import re

_DATA_IMAGE = re.compile(r"""src=(["'])data:image/([a-z0-9.+-]+);base64,([A-Za-z0-9+/=\s]+?)\1""")


def inline_images(html: str) -> tuple[str, list[email.mime.image.MIMEImage]]:
    """``html`` with ``cid:`` sources, and one attachment for each distinct image."""
    parts: dict[str, email.mime.image.MIMEImage] = {}

    def swap(match):
        quote, subtype, payload = match.groups()
        try:
            data = base64.b64decode("".join(payload.split()), validate=True)
        except binascii.Error:
            return match.group(0)
        cid = f"img-{hashlib.sha256(data).hexdigest()[:16]}@suspicious"
        if cid not in parts:
            part = email.mime.image.MIMEImage(data, _subtype=subtype)
            part.add_header("Content-ID", f"<{cid}>")
            part.add_header("Content-Disposition", "inline", filename=cid.split("@")[0])
            parts[cid] = part
        return f"src={quote}cid:{cid}{quote}"

    return _DATA_IMAGE.sub(swap, html), list(parts.values())
