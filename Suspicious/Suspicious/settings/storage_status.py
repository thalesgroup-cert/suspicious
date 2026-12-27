"""The object storage in use, and a test of each of its buckets, for Settings > Storage. No key leaves this module."""
from __future__ import annotations

import io
import logging
import os
import uuid
from datetime import timedelta

import requests

from case_handler.case_utils.form_handlers.mail.mail_form import web_submission_bucket
from common import branding
from common.storage.base import StoreError
from common.storage.buckets import bucket_name, feeder_bucket
from common.storage.registry import configured_provider_name, get_store
from profiles.profiles_utils.avatar_storage import _avatar_bucket_name
from profiles.profiles_utils.template_storage import templates_bucket_name
from settings.config import plain_section

logger = logging.getLogger("api.storage_status")

_DETAILS = {"access_denied": "access denied", "unavailable": "no answer", "not_found": "not found",
            "invalid": "the store refused the request", "already_exists": "already exists"}


class Failed(Exception):
    pass


def _buckets() -> list[tuple[str, str]]:
    return [("Feeder submissions", feeder_bucket()),
            ("Web submissions", web_submission_bucket()),
            ("Mail images", branding.media_bucket()),
            ("Avatars", _avatar_bucket_name()),
            ("Report templates", templates_bucket_name()),
            ("Mail previews", bucket_name("previews")),
            ("Analyzer screenshots", bucket_name("screenshots")),
            ("AI models", bucket_name("ai_models")),
            ("AI datasets", bucket_name("ai_datasets"))]


def describe() -> dict:
    provider = configured_provider_name()
    section = plain_section(f"storage.{provider}")
    # named fields only: the section also holds keys, in settings.json or under a name added later
    return {"provider": provider,
            "endpoint": str(section.get("endpoint") or ""),
            "public_address": str(section.get("public_endpoint") or ""),
            "region": str(section.get("region") or ""),
            "secure": bool(section.get("secure", False)),
            "buckets": [{"purpose": purpose, "name": name} for purpose, name in _buckets()]}


def _send(link: str, data: bytes) -> int:
    session = requests.Session()
    session.trust_env = False  # as the feeder: no proxy between it and the store
    verify = os.environ.get("REQUESTS_CA_BUNDLE") or os.environ.get("SSL_CERT_FILE") or True
    return session.put(link, data=data, verify=verify, timeout=(5, 15), allow_redirects=False).status_code


def _signed_upload(store, bucket: str, key: str) -> None:
    link = store.presign_put(bucket, key, timedelta(minutes=5))
    try:
        status = _send(link, b"test")
    except requests.RequestException as exc:  # its message would carry the signed link
        raise Failed(f"signed upload failed ({type(exc).__name__})") from None
    if status >= 300:
        raise Failed(f"signed upload refused (HTTP {status})")


def _try(store, bucket: str, *, signed: bool) -> None:
    key = f"_storage-test/{uuid.uuid4().hex}"
    store.put(bucket, key, io.BytesIO(b"test"), length=4)
    try:
        with store.open(bucket, key) as stream:
            if stream.read() != b"test":
                raise Failed("what was read is not what was written")
        if signed:
            _signed_upload(store, bucket, key)
    except Exception:
        try:
            store.delete(bucket, key)
        except StoreError:
            logger.warning("storage test: a test file was left in %s", bucket)
        raise
    store.delete(bucket, key)  # a refused delete is a finding too


def check() -> dict:
    try:
        store = get_store()
        buckets = _buckets()
    except Exception as exc:  # noqa: BLE001  # a missing setting or a secret store that is down
        logger.warning("storage test: the store could not be set up (%s)", type(exc).__name__)
        return {"error": "The storage client could not be set up. Check the storage settings and the secret store.",
                "buckets": []}
    feeder = buckets[0][1]
    rows, silent = [], False
    for purpose, name in buckets:
        row = {"purpose": purpose, "name": name, "result": "skipped", "detail": ""}
        rows.append(row)
        if silent:
            continue
        try:
            if store.bucket_exists(name):
                _try(store, name, signed=name == feeder)
                row["result"] = "ok"
            else:
                row["result"] = "missing"  # made on first use, not by a test
        except StoreError as exc:
            logger.warning("storage test: %s failed (%s)", name, exc.code)
            row["result"], row["detail"] = "failed", _DETAILS.get(exc.code, exc.code)
            silent = exc.code == "unavailable"
        except Failed as exc:
            row["result"], row["detail"] = "failed", str(exc)
    return {"error": "", "buckets": rows}
