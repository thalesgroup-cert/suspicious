"""The reported mail as it was received: the ``.eml`` object of its submission in the object store."""
from __future__ import annotations

import logging

from common.storage import get_store
from connectors.contrib.ai_model.mailtext import TAR_ERRORS, open_safe_tar
from score_process.scoring.cortex_analyzers.contrib.ai_minio_utils import _read_object_safe, find_mail_prefix

logger = logging.getLogger("connectors.contrib.attachment_checks")

MAX_EML_BYTES = 40 * 1024 * 1024


def read_eml(mail_archive, max_bytes: int = MAX_EML_BYTES) -> bytes | None:
    """The raw message of the mail, from the object store, else from the submission's tar.gz (a web upload is
    stored without the ``<mail_id>/`` folder the lookup needs). None when neither has it or it is over ``max_bytes``
    (read no further than one byte past the limit). A store error other than not_found propagates."""
    mail = getattr(mail_archive, "mail", None)
    mail_id = str(getattr(mail, "mail_id", "") or "")
    if not mail_id:
        return None
    client = get_store()
    location = find_mail_prefix(client, mail_id, str(getattr(mail_archive, "bucket_name", "") or ""))
    if not location:
        return _archive_eml(mail_archive, max_bytes)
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
    return _archive_eml(mail_archive, max_bytes)


def _archive_eml(mail_archive, max_bytes: int) -> bytes | None:
    stored = getattr(mail_archive, "archive", None)
    if stored is None:
        return None
    try:
        with open_safe_tar(stored) as (tar, files):
            # the first .eml at the top, by name: the parsed mail sorts before user_submission.eml
            emls = sorted((p.name, m) for p, m in files if len(p.parts) == 1 and p.name.endswith(".eml"))
            if not emls or emls[0][1].size > max_bytes:
                return None
            return tar.extractfile(emls[0][1]).read()
    except TAR_ERRORS:
        logger.warning("attachment_checks: the archive of mail %s could not be read", mail_archive.mail.mail_id)
        return None
