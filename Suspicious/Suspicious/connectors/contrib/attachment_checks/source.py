"""The reported mail as it was received: the ``.eml`` object of its submission in the object store."""
from __future__ import annotations

import logging

from common.storage import get_store
from score_process.scoring.cortex_analyzers.contrib.ai_minio_utils import _read_object_safe, find_mail_prefix

logger = logging.getLogger("connectors.contrib.attachment_checks")

MAX_EML_BYTES = 40 * 1024 * 1024


def read_eml(mail_archive, max_bytes: int = MAX_EML_BYTES) -> bytes | None:
    """The raw message of the mail, or None when the store has none or it is over ``max_bytes`` (read no further than
    one byte past the limit). A store error other than not_found propagates."""
    mail = getattr(mail_archive, "mail", None)
    mail_id = str(getattr(mail, "mail_id", "") or "")
    if not mail_id:
        return None
    client = get_store()
    location = find_mail_prefix(client, mail_id, str(getattr(mail_archive, "bucket_name", "") or ""))
    if not location:
        return None
    bucket, prefix = location
    for obj in client.list(bucket, prefix=prefix, recursive=True):
        rel = obj.name[len(prefix):]
        if "/" in rel or not rel.endswith(".eml"):
            continue
        data = _read_object_safe(client, bucket, obj.name, max_bytes + 1)
        if len(data) > max_bytes:
            logger.warning("attachment_checks: the message of mail %s is over %d bytes: not read", mail_id, max_bytes)
            return None
        return data
    return None
