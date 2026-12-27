"""The two images of the outgoing mails, kept in the media bucket.

Uploads are re-encoded to a PNG that fits a mail: what is stored is never the file that was sent.
"""
from __future__ import annotations

import base64
import hashlib
import io
import logging
from pathlib import Path

from django.core.cache import cache
from PIL import Image

from common.storage import get_store
from common.storage.base import StoreError

logger = logging.getLogger("common.branding")

SLOTS = {"company": "branding/company.png", "suspicious": "branding/suspicious.png"}
MAX_UPLOAD_BYTES = 1_048_576
MAX_SOURCE_PIXELS = 16_000_000  # checked on the header, before anything is decoded
MAX_SIZE = (600, 400)
FORMATS = ("PNG", "JPEG", "GIF", "WEBP")
_SHIPPED = {"suspicious": Path(__file__).parent / "assets" / "suspicious.png"}
_CACHE_PREFIX, _CACHE_TTL = "branding:", 60
_DOWN_PREFIX = "branding-down:"


class StoreUnavailable(Exception):
    """The object store could not be read or written."""


def get_section(name: str) -> dict:
    from settings.config import get_section as _get

    return _get(name)


def media_bucket() -> str:
    return (get_section("storage.s3") or {}).get("media_bucket") or "suspicious-media"


def normalize(raw: bytes) -> bytes:
    """``raw`` as the stored PNG. ValueError carries a message for the person who uploaded it."""
    if len(raw) > MAX_UPLOAD_BYTES:
        raise ValueError("The file is larger than 1 MB.")
    try:
        image = Image.open(io.BytesIO(raw), formats=FORMATS)
        if image.width * image.height > MAX_SOURCE_PIXELS:
            raise ValueError("The picture has too many pixels.")
        image = image.convert("RGBA")
    except ValueError:
        raise
    except Exception:  # noqa: BLE001  # Pillow raises many types on a bad file
        raise ValueError("Upload a PNG, JPEG, GIF or WebP image.") from None
    image.thumbnail(MAX_SIZE)
    out = io.BytesIO()
    image.save(out, "PNG", optimize=True)
    return out.getvalue()


def read_image(slot: str) -> bytes | None:
    """The uploaded image, or None when there is none. StoreUnavailable when the store fails."""
    key = SLOTS[slot]
    cached = cache.get(_CACHE_PREFIX + slot)
    if cached is not None:
        return cached or None
    try:
        with get_store().open(media_bucket(), key) as stream:
            data = stream.read()
    except StoreError as exc:
        if exc.code != "not_found":
            raise StoreUnavailable(exc.code) from exc
        data = b""
    except Exception as exc:  # noqa: BLE001  # a store that cannot even be built
        raise StoreUnavailable(type(exc).__name__) from exc
    cache.set(_CACHE_PREFIX + slot, data, _CACHE_TTL)
    return data or None


def data_uri(slot: str) -> str:
    """The uploaded image for a mail template, or "" : a mail is sent with or without it.

    A failure is remembered for a minute: a store that hangs would hold every mail, and a
    request that mails several people would hit its timeout.
    """
    if cache.get(_DOWN_PREFIX + slot):
        return ""
    try:
        data = read_image(slot)
    except StoreUnavailable as exc:
        cache.set(_DOWN_PREFIX + slot, True, _CACHE_TTL)
        logger.warning("mail image '%s' unavailable (%s); sending without it", slot, exc)
        return ""
    return "data:image/png;base64," + base64.b64encode(data).decode("ascii") if data else ""


def default_image(slot: str) -> bytes | None:
    path = _SHIPPED.get(slot)
    return path.read_bytes() if path else None


def save_image(slot: str, raw: bytes) -> str:
    """Store ``raw`` as the slot's image. Returns a short digest of what was stored."""
    key, data = SLOTS[slot], normalize(raw)
    try:
        store, bucket = get_store(), media_bucket()
        store.ensure_bucket(bucket)
        store.put(bucket, key, io.BytesIO(data), length=len(data), content_type="image/png")
    except Exception as exc:  # noqa: BLE001
        raise StoreUnavailable(type(exc).__name__) from exc
    cache.delete_many([_CACHE_PREFIX + slot, _DOWN_PREFIX + slot])
    return hashlib.sha256(data).hexdigest()[:12]


def delete_image(slot: str) -> None:
    key = SLOTS[slot]
    try:
        get_store().delete(media_bucket(), key)
    except StoreError as exc:
        if exc.code != "not_found":
            raise StoreUnavailable(exc.code) from exc
    except Exception as exc:  # noqa: BLE001
        raise StoreUnavailable(type(exc).__name__) from exc
    cache.delete(_CACHE_PREFIX + slot)
