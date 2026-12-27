"""The object storage in use, and a test of each of its buckets, for Settings > Storage. No key leaves this module."""
from __future__ import annotations

import io
import logging
import os
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as Late
from datetime import timedelta

import requests

from case_handler.case_utils.form_handlers.mail.mail_form import web_submission_bucket
from common import branding
from common.storage.base import StoreError
from common.storage.buckets import bucket_name, feeder_bucket
from common.storage.registry import configured_provider_name, get_presign_store, get_store, reset_store_cache
from connectors import registry
from connectors.contrib.markdown_report.service import reports_bucket_name
from connectors.delivery import get_state
from profiles.profiles_utils.avatar_storage import _avatar_bucket_name
from profiles.profiles_utils.template_storage import templates_bucket_name
from settings.config import plain_section

logger = logging.getLogger("api.storage_status")

_DETAILS = {"access_denied": "access denied", "unavailable": "no answer", "not_found": "not found",
            "invalid": "the store refused the request", "already_exists": "already exists"}


# the whole test, well under the 120 s a worker and the web server give a request
DEADLINE = 60
# one name per bucket: a file that cannot be deleted does not pile up
_KEY = "_storage-test/probe"


class Failed(Exception):
    def __init__(self, detail: str, *, silent: bool = False):
        super().__init__(detail)
        self.silent = silent  # the store did not answer: ask it nothing more


# the storage.s3 key of each bucket, in the order of bucket_rows
BUCKET_KEYS = ("feeder_bucket", "web_bucket", "media_bucket", "avatars_bucket", "templates_bucket",
               "previews_bucket", "screenshots_bucket", "ai_models_bucket", "ai_datasets_bucket")
_PURPOSES = ("Feeder submissions", "Web submissions", "Mail images", "Avatars", "Report templates",
             "Mail previews", "Analyzer screenshots", "AI models", "AI datasets")
_READ = (feeder_bucket, web_submission_bucket, lambda: branding.media_bucket(), _avatar_bucket_name,
         templates_bucket_name, lambda: bucket_name("previews"), lambda: bucket_name("screenshots"),
         lambda: bucket_name("ai_models"), lambda: bucket_name("ai_datasets"))


def bucket_rows(names: dict | None = None) -> list[tuple[str, str]]:
    """(purpose, bucket) as used now, or of ``names`` (BUCKET_KEYS), which the page has not saved yet."""
    rows = [(purpose, names[key] if names else read())
            for purpose, key, read in zip(_PURPOSES, BUCKET_KEYS, _READ)]
    if get_state("markdown_report").enabled:  # off, nothing writes there
        try:
            config = registry.instantiate("markdown_report").config
        except Exception:  # noqa: BLE001  # the name then comes from storage.s3
            config = None
        rows.append(("Case reports", reports_bucket_name(config)))
    return rows


def describe() -> dict:
    provider = configured_provider_name()
    section = plain_section(f"storage.{provider}")
    # named fields only: the section also holds keys, in settings.json or under a name added later
    return {"provider": provider,
            "endpoint": str(section.get("endpoint") or section.get("api_endpoint") or ""),
            "public_address": str(section.get("public_endpoint") or ""),
            "region": str(section.get("region") or section.get("location") or ""),
            "secure": str(section.get("secure", False)).strip().lower() in ("true", "1", "yes"),
            "sign_in": str(section.get("credentials") or ("adc" if provider == "gcs" else "keys")).strip().lower(),
            "universe_domain": str(section.get("universe_domain") or ""),
            "buckets": [{"purpose": purpose, "name": name} for purpose, name in bucket_rows()]}


def _send(link: str, data: bytes) -> int:
    session = requests.Session()
    session.trust_env = False  # as the feeder: no proxy between it and the store
    verify = os.environ.get("REQUESTS_CA_BUNDLE") or os.environ.get("SSL_CERT_FILE") or True
    return session.put(link, data=data, verify=verify, timeout=(5, 15), allow_redirects=False).status_code


def _signed_upload(store, bucket: str) -> None:
    try:
        link = store.presign_put(bucket, _KEY, timedelta(minutes=5))
    except StoreError:
        raise Failed("upload links cannot be signed") from None
    try:
        status = _send(link, b"test")
    except OSError as exc:  # every requests error, and a CA file that is not there; the message has the link
        raise Failed(f"signed upload failed ({type(exc).__name__})",
                     silent=isinstance(exc, requests.RequestException)) from None
    if status >= 300:
        raise Failed(f"signed upload refused (HTTP {status})")


def _delete(store, bucket: str) -> None:
    try:
        store.delete(bucket, _KEY)
    except StoreError as exc:
        logger.warning("storage test: %s/%s may be left (%s)", bucket, _KEY, exc.code)
        raise Failed("the test file could not be deleted", silent=exc.code == "unavailable") from None


def _try(store, bucket: str, *, signed: bool) -> str:
    """"ok" or "missing". A missing bucket is made on first use, not by a test."""
    if not store.bucket_exists(bucket):
        return "missing"
    try:
        # inside the try: a write that times out may still have saved the file
        store.put(bucket, _KEY, io.BytesIO(b"test"), length=4)
        with store.open(bucket, _KEY) as stream:
            if stream.read() != b"test":
                raise Failed("what was read is not what was written")
        if signed:
            _signed_upload(store, bucket)
    except Exception:
        try:
            _delete(store, bucket)
        except Failed:
            pass  # the first failure is the one to show
        raise
    _delete(store, bucket)
    return "ok"


def check() -> dict:
    buckets = bucket_rows()
    try:
        reset_store_cache()  # test the settings of now, not those this process first used
        store = get_store()
        get_presign_store()  # the client that signs the browser's links
    except Exception as exc:  # noqa: BLE001  # a missing setting or a secret store that is down
        logger.warning("storage test: the store could not be set up (%s)", type(exc).__name__)
        return {"error": "The storage client could not be set up. Check the storage settings and the secret store.",
                "buckets": []}
    return {"error": "", "buckets": run(store, buckets, buckets[0][1])}


def run(store, buckets: list[tuple[str, str]], feeder: str) -> list[dict]:
    """The test of each bucket; the feeder's also with a signed upload."""
    rows, silent, end = [], False, time.monotonic() + DEADLINE
    # in a thread so the answer does not wait for a store client with longer time limits than a request has;
    # ponytail: an abandoned call keeps its thread until the client gives up
    pool = ThreadPoolExecutor(max_workers=1)
    for purpose, name in buckets:
        row = {"purpose": purpose, "name": name, "result": "skipped", "detail": ""}
        rows.append(row)
        left = end - time.monotonic()
        if silent or left <= 0:
            continue
        try:
            row["result"] = pool.submit(_try, store, name, signed=name == feeder).result(timeout=left)
        except Late:
            row["result"], row["detail"], silent = "failed", "no answer", True
        except StoreError as exc:
            logger.warning("storage test: %s failed (%s)", name, exc.code)
            row["result"], row["detail"] = "failed", _DETAILS.get(exc.code, exc.code)
            silent = exc.code == "unavailable"
        except Failed as exc:
            row["result"], row["detail"], silent = "failed", str(exc), exc.silent
        except Exception as exc:  # noqa: BLE001  # one bucket, not the whole test
            logger.warning("storage test: %s failed (%s)", name, type(exc).__name__)
            row["result"], row["detail"] = "failed", type(exc).__name__
    pool.shutdown(wait=False, cancel_futures=True)
    return rows
