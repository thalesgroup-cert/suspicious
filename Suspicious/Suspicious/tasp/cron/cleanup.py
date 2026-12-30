import logging
import os
import shutil
import time
from pathlib import Path

from django.utils import timezone
from datetime import timedelta
from cortex_job.models import AnalyzerReport
from file_process.models import File
from settings.config import get_config

logger = logging.getLogger("tasp.cron.cleanup_phishing")

UPLOAD_RETENTION_DAYS = 30
# Each entry of these folders is one submission or one file. A root inside another root is not an entry of it.
FEEDER_UPLOADS = Path("/app/case/feeder")
UPLOAD_ROOTS = (Path("/app/case"), Path("/app/case/files"), FEEDER_UPLOADS,
                Path("/tmp/mail_feeder_global_submission"))  # noqa: S108


def delete_old_analyzer_reports(days: int = 30) -> None:
    """Supprime les AnalyzerReport plus vieux que `days` jours."""
    cutoff = timezone.now() - timedelta(days=days)
    try:
        AnalyzerReport.objects.filter(creation_date__lt=cutoff).delete()
    except Exception:
        logger.exception("Failed to delete old analyzer reports")


def _last_change(path: Path) -> float:
    """The newest change of ``path`` or of anything in it. Links are not followed."""
    newest = path.lstat().st_mtime
    if not path.is_symlink():
        for root, dirs, names in os.walk(path):
            for name in dirs + names:
                newest = max(newest, os.lstat(os.path.join(root, name)).st_mtime)
    return newest


def delete_old_uploads() -> None:
    """Delete the uploads older than ``uploads.retention_days`` from the work folders. The object store is not touched.

    A value that is not a whole number over 0 keeps everything. The file records lose their path first, so that a redo is
    refused (``api.views.investigations``) instead of replacing a verdict with one that never saw the file.
    """
    days = get_config("uploads.retention_days", UPLOAD_RETENTION_DAYS)
    if type(days) is not int or days <= 0:  # bool is not a number here
        return
    # ponytail: open cases are not looked up; the shortest retention is a day and a job is failed after hours
    cutoff = time.time() - days * 86400
    old = []
    for root in UPLOAD_ROOTS:
        for path in root.iterdir() if root.is_dir() else ():
            try:
                if path not in UPLOAD_ROOTS and _last_change(path) < cutoff:
                    old.append(path)
            except OSError as exc:  # changed while it was read: the next run sees it again
                logger.warning("Upload not checked: %s", type(exc).__name__)
    if not old:
        return

    gone = {str(path) for path in old}
    for pk, stored in File.objects.exclude(tmp_path="").values_list("pk", "tmp_path").iterator():
        if not gone.isdisjoint(map(str, Path("/tmp", stored).parents)):  # noqa: S108  # a relative path is under /tmp
            File.objects.filter(pk=pk, tmp_path=stored).update(tmp_path="")  # not when it was sent again meanwhile

    failed = 0
    for path in old:
        try:
            if path.is_dir() and not path.is_symlink():
                shutil.rmtree(path)
            else:
                path.unlink()
        except OSError as exc:
            failed += 1
            logger.warning("Upload not deleted: %s", type(exc).__name__)
    logger.info("Deleted %d uploads older than %d days, %d failed", len(old) - failed, days, failed)
