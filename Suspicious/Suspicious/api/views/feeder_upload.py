"""The feeder uploads a submission without a storage key: links to write its files, then a commit that checks them.

The submission is visible to the scanner only once ``_status.json`` exists, and only this module writes it for a
feeder configured by the backend.
"""
from __future__ import annotations

import io
import json
import logging
import re
from datetime import timedelta

from drf_spectacular.utils import extend_schema
from rest_framework import serializers
from rest_framework.permissions import BasePermission, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from common import branding
from common.storage.base import StoreError
from common.storage.buckets import feeder_bucket
from common.storage.registry import get_store
from mail_feeder import submission_contract as sc
from settings.feeder import feeder_option

logger = logging.getLogger(__name__)

MAX_FILES = 10000
LINK_LIFETIME = timedelta(minutes=15)
_ID = re.compile(r"(?!\.\.?$)[\w.-]{1,255}")


class IsFeeder(BasePermission):
    def has_permission(self, request, view):
        return request.user.groups.filter(name="feeder").exists()


class Refused(Exception):
    def __init__(self, code: str, detail: str, status: int = 400):
        super().__init__(detail)
        self.code, self.detail, self.status = code, detail, status


def _safe(name) -> bool:
    """A relative object name the scanner can turn into a path inside the submission."""
    if not isinstance(name, str) or not 0 < len(name) <= 900 or "\x00" in name or name == sc.STATUS_OBJECT_NAME:
        return False
    return all(part not in ("", ".", "..") for part in name.replace("\\", "/").split("/"))


def _size_limit() -> int:
    """Bytes of one submission: far above what one report writes, ``max_total_mb`` caps the mail it came from."""
    return max(1024, 40 * feeder_option("feeder.max_total_mb")) * 1024 * 1024


class _FeederView(APIView):
    permission_classes = [IsAuthenticated, IsFeeder]
    throttle_classes = []  # one trusted account, several requests per mail

    def handle_exception(self, exc):
        if isinstance(exc, Refused):
            return Response({"detail": exc.detail, "code": exc.code}, status=exc.status)
        if isinstance(exc, StoreError):
            logger.error("feeder upload: the object store failed (%s)", exc.code)
            return Response({"detail": "object storage failed", "code": "storage"}, status=503)
        return super().handle_exception(exc)

    def submission(self, request, submission_id: str) -> tuple[str, list[str]]:
        """The bucket and the file names of a request about a submission that is not committed yet."""
        files = request.data.get("files") if isinstance(request.data, dict) else None
        if not _ID.fullmatch(submission_id) or "-submission" not in submission_id or not isinstance(files, list) or not files:
            raise Refused("bad_name", "a submission id and a list of file names are needed")
        if len(files) > MAX_FILES:
            raise Refused("too_many", f"more than {MAX_FILES} files")
        if not all(_safe(name) for name in files):
            raise Refused("bad_name", "a file name is not allowed")
        bucket = feeder_bucket()
        store = get_store()
        store.ensure_bucket(bucket)
        try:
            store.stat(bucket, f"{submission_id}/{sc.STATUS_OBJECT_NAME}")
        except StoreError as exc:
            if exc.code != "not_found":
                raise
            return bucket, files
        raise Refused("committed", "this submission is already committed", 409)


class _Names(serializers.Serializer):
    files = serializers.ListField(child=serializers.CharField())


@extend_schema(tags=["Feeder"], request=_Names)
class UploadLinksView(_FeederView):
    def post(self, request, submission_id: str):
        bucket, files = self.submission(request, submission_id)
        total = request.data.get("bytes")
        if isinstance(total, int) and total > _size_limit():
            raise Refused("too_large", "the submission is over the limit")
        store = get_store()
        return Response({"links": {
            name: store.presign_put(bucket, f"{submission_id}/{name}", LINK_LIFETIME) for name in files}})


@extend_schema(tags=["Feeder"], request=_Names)
class CommitView(_FeederView):
    def post(self, request, submission_id: str):
        bucket, files = self.submission(request, submission_id)
        store = get_store()
        prefix = f"{submission_id}/"
        found = {obj.name[len(prefix):]: [obj.size, obj.etag] for obj in store.list(bucket, prefix, True)}
        if not set(files) <= set(found):
            raise Refused("missing", "not every file arrived")
        too_many = len(found) > MAX_FILES
        if too_many or sum(size for size, _ in found.values()) > _size_limit():
            store.delete_many(bucket, [prefix + name for name in found])  # this answer is final: keep nothing
            raise Refused("too_many" if too_many else "too_large", "the submission is over the limit")
        # the report itself is at the top; a sender names attachments, so the same name lower down means nothing
        wrappers = [n for n in found if "/" not in n and n.endswith(sc.SUBMISSION_EML_SUFFIX)]
        if len(wrappers) != 1:
            raise Refused("bad_name", "a submission has one report file at its top")
        emails, attachments = [], []
        for name in sorted(found):
            # the wrapper and the parsed email.json are not things to analyze
            if name == wrappers[0] or name.rsplit("/", 1)[-1] == "email.json":
                continue
            (emails if name.lower().endswith(".eml") else attachments).append(prefix + name)
        manifest = sc.build_status(
            sc.STATUS_TODO, submission_id=submission_id,
            reported_by=str(request.data.get("reported_by") or "")[:320],
            emails_to_analyze=emails, attachments=attachments,
            reporter_note=str(request.data.get("reporter_note") or ""))
        manifest["files"] = found  # upload links outlive the commit: the scanner takes these and nothing else
        raw = json.dumps(manifest, ensure_ascii=False).encode("utf-8")
        store.put(bucket, prefix + sc.STATUS_OBJECT_NAME, io.BytesIO(raw), length=len(raw),
                  content_type="application/json")
        return Response({})


@extend_schema(tags=["Feeder"])
class FeederStorageView(_FeederView):
    def get(self, request):
        """Whether the store answers, and a link for each mail image. A link to an image nobody uploaded gives 404."""
        try:
            store = get_store()
            store.bucket_exists(feeder_bucket())
            media = branding.media_bucket()
            images = {slot: store.presign_get(media, key, LINK_LIFETIME) for slot, key in branding.SLOTS.items()}
        except StoreError as exc:
            logger.error("feeder storage check failed (%s)", exc.code)
            return Response({"ok": False, "images": {}})
        return Response({"ok": True, "images": images})
