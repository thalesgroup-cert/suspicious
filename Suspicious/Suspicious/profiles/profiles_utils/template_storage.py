"""ObjectStore-backed persistence for per-user Jinja2 Markdown report templates.

Mirrors `avatar_storage.py` by talking directly to `common.storage.get_store()`
with keys strictly namespaced under `templates/users/{user_id}/{uuid}.md.j2`
inside the configurable `suspicious-templates` bucket, ensuring full isolation
across users and compatibility between `suspicious` (Web) and `suspicious_celery`
containers without sharing `MEDIA_ROOT`.
"""
from __future__ import annotations

import hashlib
import io
import logging
import re
import uuid
from dataclasses import dataclass

from common.storage import StoreError, get_store
from settings.config import get_section

logger = logging.getLogger(__name__)

DEFAULT_TEMPLATES_BUCKET = "suspicious-templates"
TEMPLATE_MAX_BYTES = 256 * 1024  # 256 KiB
_KEY_PATTERN = re.compile(r"^templates/users/([0-9]+)/([0-9a-f]{32})\.md\.j2$")


class InvalidReportTemplate(ValueError):
    """Raised when an uploaded user template fails size, UTF-8, or ownership checks."""


@dataclass(frozen=True)
class StoredTemplateObject:
    """Metadata returned after persisting a user report template in ObjectStore."""

    bucket: str
    object_key: str
    sha256: str
    size_bytes: int


def templates_bucket_name() -> str:
    """Return configured S3 bucket for user report templates (default: `suspicious-templates`)."""
    try:
        return (get_section("storage.s3") or {}).get("templates_bucket") or DEFAULT_TEMPLATES_BUCKET
    except (Exception, AssertionError) as exc:
        logger.debug(
            "Failed to read templates_bucket from config (%s); using default %s",
            exc,
            DEFAULT_TEMPLATES_BUCKET,
        )
        return DEFAULT_TEMPLATES_BUCKET


def validate_user_template_key(user_id: int, object_key: str) -> str:
    """Enforce strict per-user key namespace isolation (`templates/users/{user_id}/{uuid}.md.j2`)."""
    uid = int(user_id)
    if uid <= 0:
        raise InvalidReportTemplate("Invalid user_id for template storage.")
    key = str(object_key or "").strip()
    if not key or ".." in key or "\\" in key or "\x00" in key:
        raise InvalidReportTemplate("Invalid template object key.")

    match = _KEY_PATTERN.match(key)
    if not match:
        raise InvalidReportTemplate(f"Malformed template object key: {key!r}")

    key_uid = int(match.group(1))
    if key_uid != uid:
        raise PermissionError(
            f"Cross-user template key access denied: user_id={uid} cannot access key owned by {key_uid}."
        )
    return key


def validate_template_payload(raw: bytes | str) -> tuple[str, bytes, str]:
    """Validate size, strict UTF-8 encoding, NUL absence, and compute SHA-256 digest."""
    if isinstance(raw, str):
        if "\x00" in raw:
            raise InvalidReportTemplate("Template must not contain NUL characters.")
        raw_bytes = raw.encode("utf-8")
        text = raw
    elif isinstance(raw, (bytes, bytearray, memoryview)):
        raw_bytes = bytes(raw)
        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise InvalidReportTemplate("Template must be valid UTF-8 text.") from exc
        if "\x00" in text:
            raise InvalidReportTemplate("Template must not contain NUL bytes.")
    else:
        raise InvalidReportTemplate("Template content must be bytes or UTF-8 string.")

    if len(raw_bytes) == 0 or not text.strip():
        raise InvalidReportTemplate("Template content must not be empty.")
    if len(raw_bytes) > TEMPLATE_MAX_BYTES:
        raise InvalidReportTemplate(
            f"Template too large: {len(raw_bytes)} bytes (maximum {TEMPLATE_MAX_BYTES} bytes)."
        )

    digest = hashlib.sha256(raw_bytes).hexdigest()
    return text, raw_bytes, digest


def store_user_template(user_id: int, content: bytes | str) -> StoredTemplateObject:
    """Validate and upload a user's Jinja2 Markdown template into `suspicious-templates`."""
    uid = int(user_id)
    if uid <= 0:
        raise InvalidReportTemplate("Invalid user_id for template storage.")

    _text, raw_bytes, digest = validate_template_payload(content)
    bucket = templates_bucket_name()
    object_key = f"templates/users/{uid}/{uuid.uuid4().hex}.md.j2"

    store = get_store()
    store.ensure_bucket(bucket)
    store.put(
        bucket,
        object_key,
        io.BytesIO(raw_bytes),
        length=len(raw_bytes),
        content_type="text/markdown; charset=utf-8",
        metadata={
            "user_id": str(uid),
            "sha256": digest,
        },
    )
    return StoredTemplateObject(
        bucket=bucket,
        object_key=object_key,
        sha256=digest,
        size_bytes=len(raw_bytes),
    )


def load_user_template(
    user_id: int,
    object_key: str,
    *,
    expected_sha256: str | None = None,
) -> str:
    """Read, validate, and decode a user's isolated template from `suspicious-templates`."""
    safe_key = validate_user_template_key(user_id, object_key)
    bucket = templates_bucket_name()
    store = get_store()
    with store.open(bucket, safe_key) as stream:
        # Read at most TEMPLATE_MAX_BYTES + 1 to bound memory even on tampered objects.
        raw_bytes = stream.read(TEMPLATE_MAX_BYTES + 1)

    text, _checked_bytes, digest = validate_template_payload(raw_bytes)
    if expected_sha256 and digest != expected_sha256:
        raise InvalidReportTemplate(
            f"Stored template integrity mismatch for {safe_key!r}: expected {expected_sha256}, got {digest}."
        )
    return text


def verify_user_template(
    user_id: int,
    object_key: str,
    *,
    expected_sha256: str | None = None,
) -> bool:
    """Return True if the user's template object exists in ObjectStore and passes validation."""
    try:
        safe_key = validate_user_template_key(user_id, object_key)
        bucket = templates_bucket_name()
        info = get_store().stat(bucket, safe_key)
        if info.size <= 0 or info.size > TEMPLATE_MAX_BYTES:
            return False
        if expected_sha256 is not None:
            load_user_template(user_id, safe_key, expected_sha256=expected_sha256)
        return True
    except (StoreError, InvalidReportTemplate, OSError):
        return False


def delete_user_template(user_id: int, object_key: str) -> None:
    """Best-effort delete of a user's stored template object; enforces user ownership."""
    if not object_key:
        return
    safe_key = validate_user_template_key(user_id, object_key)
    try:
        get_store().delete(templates_bucket_name(), safe_key)
    except Exception as exc:
        logger.warning("Failed to delete user template object %r: %s", safe_key, exc)
