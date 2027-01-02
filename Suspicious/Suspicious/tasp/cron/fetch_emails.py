import email as stdlib_email
import io
import json
import os
import re
import shutil
import logging
from datetime import datetime, timezone
from typing import Optional
from django.core.cache import cache
from common.storage import FREE_FORM_BUCKET_TAGS, ObjectStore, get_store
from .utils import safe_execution, load_config, ensure_dir, _safe_object_name
from mail_feeder.minio_submission.minio import MinioEmailService
from common.storage.buckets import feeder_bucket
from tasp.cron.cleanup import FEEDER_UPLOADS
from tasp.cron.prefix_source import PrefixSource
from mail_feeder import submission_contract as sc

logger = logging.getLogger("tasp.cron.fetch_and_process_emails")

import os as _os_cfg
CONFIG_PATH = _os_cfg.environ.get("SUSPICIOUS_CONFIG_PATH", "/app/settings.json")

MANIFEST_OBJECT_NAME = "metadata.json"
SUBMISSION_EML_SUFFIX = "submission.eml"
EMAIL_DIR_PATTERN = re.compile(r"^\d{12}-[a-f0-9]+$")


# Object store

def _init_store() -> Optional[ObjectStore]:
    try:
        return get_store()
    except Exception:
        logger.exception("Object store initialization failed")
        return None


# Manifest helpers

def _extract_reported_by(submission_eml_path: str) -> str:
    """
    Extract the reporter's bare email address from the submission wrapper .eml.
    Returns an empty string if parsing fails, never raises.
    """
    try:
        with open(submission_eml_path, "rb") as f:
            msg = stdlib_email.message_from_bytes(f.read())
        from_header = msg.get("From", "")
        match = re.search(r"[\w.+\-]+@[\w.\-]+\.\w+", from_header)
        return match.group(0) if match else ""
    except Exception:
        logger.warning("Could not parse reported_by from %s", submission_eml_path)
        return ""


def _collect_manifest_fields(
    bucket_path: str,
    submission_path: str,
    bucket_name: str,
) -> dict:
    """
    Walk the already-downloaded bucket directory and build the manifest payload.

    Returns a dict ready to be JSON-serialised as metadata.json:
      submission_id     : bucket name (stable unique ID for this submission)
      reported_by       : From address extracted from the submission wrapper .eml
      submitted_at      : UTC ISO-8601 timestamp of manifest creation
      emails_to_analyze : relative object keys for .eml files to analyse
                          (excludes the wrapper submission.eml itself)
      attachments       : relative object keys for every other file
    """
    reported_by = _extract_reported_by(submission_path)
    emails_to_analyze: list[str] = []
    attachments: list[str] = []

    for dirpath, _, filenames in os.walk(bucket_path):
        for filename in filenames:
            full = os.path.join(dirpath, filename)
            rel = os.path.relpath(full, bucket_path).replace(os.sep, "/")

            if filename.endswith(SUBMISSION_EML_SUFFIX):
                continue
            elif filename.endswith(".eml"):
                emails_to_analyze.append(rel)
            else:
                attachments.append(rel)

    return {
        "submission_id": bucket_name,
        "reported_by": reported_by,
        "submitted_at": datetime.now(tz=timezone.utc).isoformat(),
        "emails_to_analyze": emails_to_analyze,
        "attachments": attachments,
    }


def _write_manifest(
    client: ObjectStore,
    bucket_name: str,
    manifest: dict,
    bucket_path: str,
) -> None:
    """
    Write metadata.json to the MinIO bucket AND save a local copy under
    bucket_path so that MinioEmailService can read it from the filesystem
    without an extra round-trip.

    Logs a warning on failure, never raises, so a manifest write failure
    does not abort the rest of the processing loop.
    """
    raw = json.dumps(manifest, indent=2, ensure_ascii=False).encode("utf-8")

    try:
        client.put(
            bucket_name,
            MANIFEST_OBJECT_NAME,
            io.BytesIO(raw),
            length=len(raw),
            content_type="application/json",
        )
        logger.debug(
            "Manifest written to MinIO bucket %s (%d eml(s), reported_by=%s)",
            bucket_name,
            len(manifest.get("emails_to_analyze", [])),
            manifest.get("reported_by", ""),
        )
    except Exception:
        logger.warning(
            "Failed to write manifest to MinIO bucket %s: "
            "MinioScanner will reconcile on next processor run.",
            bucket_name,
            exc_info=True,
        )

    local_path = os.path.join(bucket_path, MANIFEST_OBJECT_NAME)
    try:
        with open(local_path, "wb") as f:
            f.write(raw)
    except OSError:
        logger.warning("Could not write local manifest copy to %s", local_path, exc_info=True)


def _kept_copy(email_dir: str, identifier: str) -> str:
    """Copy a mail's folder to where the web and worker containers keep uploads, and return the copy.

    The analyzers start in a later task and a redo comes days later: both open the paths recorded here, after the download
    folder is deleted. ``tasp.cron.cleanup`` removes the copy after ``uploads.retention_days``. When it cannot be written
    the mail is still taken in, from the download folder: its attachments then show as not analyzed.
    """
    kept = os.path.join(FEEDER_UPLOADS, identifier, os.path.basename(email_dir))
    try:
        shutil.rmtree(kept, ignore_errors=True)  # left by a try that failed
        return shutil.copytree(email_dir, kept)
    except OSError as exc:
        logger.error("Mail files not kept, attachments will not be analyzed: %s", type(exc).__name__)
        return email_dir


def _handoff_submission(bucket_path: str, submission_path: str, identifier: str, reported_by: str, processor, reporter_note: str = "", done_emails=frozenset(), on_email_done=None) -> list[str]:
    """Copy the wrapper into each email dir, keep a copy, archive it, hand it to the processor.

    Shared by the legacy bucket path and the new prefix path.

    ``done_emails`` / ``on_email_done`` give the prefix path crash-safe
    idempotency: an email dir already in ``done_emails`` is skipped, and
    ``on_email_done(dir_name)`` is called after each successful hand-off so the
    caller can durably record it. The legacy path passes neither (its
    whole-bucket Status tag already gates reprocessing).

    Returns the email dirs the processor reported as failed, so the caller can
    avoid marking a submission done when part of it was dropped.
    """
    failed: list[str] = []
    for entry in os.scandir(bucket_path):
        if not (entry.is_dir() and EMAIL_DIR_PATTERN.match(entry.name)):
            continue
        if entry.name in done_emails:
            logger.info("Skipping already-ingested email %s/%s", identifier, entry.name)
            continue
        shutil.copy(submission_path, os.path.join(entry.path, "user_submission.eml"))
        workdir = _kept_copy(entry.path, identifier)
        shutil.make_archive(workdir, "gztar", workdir)
        ok = processor.process_emails_from_minio_workdir(
            workdir, identifier, reported_by=reported_by,
            reporter_note=reporter_note,
        )
        if ok is False:
            failed.append(entry.name)
            continue
        if on_email_done is not None:
            on_email_done(entry.name)
    return failed


def _already_ingested(bucket_path: str) -> set[str]:
    """Email dirs under *bucket_path* that already have a case.

    A bucket reclaimed after a killed run may be half-ingested; redoing those
    emails would create a second case for the same mail.
    """
    from case_handler.models import Case

    dirs = [e.name for e in os.scandir(bucket_path)
            if e.is_dir() and EMAIL_DIR_PATTERN.match(e.name)]
    return set(
        Case.objects.filter(fileOrMail__mail__mail_id__in=dirs)
        .values_list("fileOrMail__mail__mail_id", flat=True)
    )


# Prefix-based contract helpers (portable feeder contract)

def _process_prefix_submissions(base_path: str, bucket_name: str) -> None:
    """Process submissions written by the portable prefix contract.

    For each pending prefix in *bucket_name*:
      1. Acquire a per-submission Redis lock.
      2. Set status → processing.
      3. Download all objects under the prefix.
      4. Hand off to MinioEmailService.
      5. Set status → done.
    On any error, rolls back to todo.  Always releases the lock.
    """
    client = _init_store()
    if not client or not client.bucket_exists(bucket_name):
        return
    source = PrefixSource(client, bucket_name)
    processor = MinioEmailService()

    for submission_id in source.iter_pending():
        lock_key = f"lock:feeder_submission:{bucket_name}:{submission_id}"
        if not cache.add(lock_key, "1", timeout=900):
            logger.debug("Submission %s already locked, skipping", submission_id)
            continue
        work_root = os.path.join(base_path, submission_id)
        try:
            source.set_status(submission_id, sc.STATUS_PROCESSING)
            wrapper = source.download_submission(submission_id, base_path)
            if not wrapper:
                logger.warning("No wrapper in %s, leaving todo", submission_id)
                source.set_status(submission_id, sc.STATUS_TODO)
                continue
            with os.scandir(os.path.dirname(wrapper)) as entries:
                has_mail = any(e.is_dir() and EMAIL_DIR_PATTERN.match(e.name) for e in entries)
            if not has_mail:
                logger.error("No mail folder in %s, leaving todo", submission_id)
                source.set_status(submission_id, sc.STATUS_TODO)
                continue
            status = source.read_status(submission_id)
            reported_by = (status or {}).get("reported_by") or _extract_reported_by(wrapper)
            reporter_note = (status or {}).get("reporter_note") or ""
            done_emails = set((status or {}).get("processed_emails") or [])
            failed = _handoff_submission(
                os.path.dirname(wrapper), wrapper, submission_id,
                reported_by, processor, reporter_note=reporter_note,
                done_emails=done_emails,
                on_email_done=lambda d, sid=submission_id: source.mark_email_done(sid, d),
            )
            if failed:
                logger.error("Submission %s: %d email(s) were not ingested: %s",
                             submission_id, len(failed), failed)
            source.set_status(submission_id, sc.STATUS_DONE)
        except Exception:
            logger.exception("Error processing prefix submission %s", submission_id)
            try:
                source.set_status(submission_id, sc.STATUS_TODO)
            except Exception:
                logger.warning("Could not roll back status for %s", submission_id)
        finally:
            shutil.rmtree(work_root, ignore_errors=True)
            cache.delete(lock_key)


# Main entrypoint

def fetch_and_process_emails(config_path: str = CONFIG_PATH) -> None:
    """
    Main cron entry point.

    Runs both read paths:
    - Legacy: downloads all objects from MinIO buckets tagged Status=To Do,
      writes a metadata.json manifest, hands each email subdirectory to
      MinioEmailService, then tags the bucket as Done.
    - Portable prefix contract: reads submissions from a single feeder bucket
      using the prefix-per-submission layout written by the Go feeder.
    """
    cfg = load_config(config_path)
    base_temp = cfg.temp_dir
    ensure_dir(base_temp)
    logger.info("Starting email fetch job")
    # one try each: a role that may not list buckets must not stop the feeder's submissions
    for scan in (lambda: _process_minio_buckets(base_temp),
                 lambda: _process_prefix_submissions(base_temp, feeder_bucket())):
        try:
            scan()
        except Exception:
            logger.exception("Error in email fetch job")
    logger.info("Email fetch job completed")


def _process_minio_buckets(base_path: str) -> None:
    client = _init_store()
    if not client:
        return
    if FREE_FORM_BUCKET_TAGS not in client.capabilities:
        logger.info("Storage provider has no free-form bucket labels; legacy bucket scanner skipped")
        return

    minio_processor = MinioEmailService()

    for bucket in client.list_buckets():
        with safe_execution(f"process bucket {bucket}"):

            try:
                tags = client.get_bucket_labels(bucket)
                status = tags.get("Status")
                # "Processing" is picked up too: if no live run holds the lock
                # below, the worker that tagged it was killed mid-bucket.
                if status not in ("To Do", "Processing"):
                    continue
            except Exception:
                continue

            lock_key = f"lock:minio_bucket:{bucket}"
            if not cache.add(lock_key, "1", timeout=900):
                logger.debug("Bucket %s already locked, skipping", bucket)
                continue

            try:
                if status == "Processing":
                    logger.warning("Reclaiming bucket %s left in Processing by a killed run", bucket)
                logger.debug("Processing bucket %s", bucket)

                try:
                    client.set_bucket_labels(bucket, {"Status": "Processing"})
                except Exception:
                    logger.warning("Failed to set Processing tag for %s", bucket)

                bucket_path = os.path.join(base_path, bucket)
                ensure_dir(bucket_path)

                submission_path: Optional[str] = None

                for obj in client.list(bucket, "", True):
                    try:
                        safe_name = _safe_object_name(obj.name)
                    except ValueError:
                        logger.warning(
                            "Skipping unsafe object name %r in bucket %s",
                            obj.name, bucket,
                        )
                        continue

                    dst = os.path.join(bucket_path, safe_name)
                    ensure_dir(os.path.dirname(dst))
                    client.download(bucket, obj.name, dst)

                    if obj.name.endswith(SUBMISSION_EML_SUFFIX):
                        submission_path = dst

                if not submission_path:
                    logger.debug("No submission.eml found in %s, skipping", bucket)
                    continue

                manifest = _collect_manifest_fields(bucket_path, submission_path, bucket)
                _write_manifest(client, bucket, manifest, bucket_path)

                logger.debug(
                    "Bucket %s: %d email(s), reported_by=%s",
                    bucket,
                    len(manifest["emails_to_analyze"]),
                    manifest["reported_by"],
                )

                done = _already_ingested(bucket_path) if status == "Processing" else frozenset()
                failed = _handoff_submission(
                    bucket_path, submission_path, bucket,
                    manifest["reported_by"], minio_processor,
                    done_emails=done,
                )
                if failed:
                    logger.error(
                        "Bucket %s: %d email(s) were not ingested: %s",
                        bucket, len(failed), failed,
                    )

                final = "Error" if failed else "Done"
                try:
                    client.set_bucket_labels(bucket, {"Status": final})
                except Exception:
                    logger.exception("Failed to tag bucket %s as %s", bucket, final)

            except Exception:
                logger.exception("Error while processing bucket %s", bucket)

                try:
                    client.set_bucket_labels(bucket, {"Status": "To Do"})
                except Exception:
                    logger.warning("Failed to rollback status for %s", bucket)

            finally:
                shutil.rmtree(bucket_path, ignore_errors=True)
                cache.delete(lock_key)