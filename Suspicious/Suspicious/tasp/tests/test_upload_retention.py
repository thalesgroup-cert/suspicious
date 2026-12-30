"""Old uploads are deleted from the work folders after uploads.retention_days."""
import os
import tempfile
import time
from pathlib import Path
from unittest import mock

from django.test import TestCase

from cortex_job.cortex_utils.cortex_and_job_management import CortexJob
from file_process.models import File
from hash_process.models import Hash
from settings.models import RuntimeConfig
from tasp.cron import cleanup

DAY = 86400


def age(path: Path, days: float) -> None:
    """Give ``path`` and everything in it a last change ``days`` ago."""
    then = time.time() - days * DAY
    for root, _dirs, names in os.walk(path, topdown=False):
        for name in names:
            os.utime(os.path.join(root, name), (then, then), follow_symlinks=False)
        os.utime(root, (then, then))


class UploadRetentionTests(TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.cases, self.mails = self.base / "case", self.base / "mails"
        self.mails.mkdir()
        patcher = mock.patch.object(cleanup, "UPLOAD_ROOTS", (self.cases, self.cases / "files", self.cases / "feeder", self.mails))
        patcher.start()
        self.addCleanup(patcher.stop)

    def upload(self, *parts: str, days: float) -> Path:
        path = self.base.joinpath(*parts)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("made up")
        age(path.parent, days)
        return path

    def record(self, path: Path) -> File:
        return File.objects.create(linked_hash=Hash.objects.create(value=os.urandom(32).hex()),
                                   file_path=path.name, tmp_path=str(path), other_names="")

    def keep_days(self, value) -> None:
        RuntimeConfig.objects.update_or_create(scope="backend", key="uploads.retention_days", defaults={"value": value})

    def test_only_what_is_older_than_30_days_goes(self):
        old = [self.upload("case", "jo-submission-1", "x", "a.eml", days=31),
               self.upload("case", "files", "aaa", "a.pdf", days=31), self.upload("mails", "m1", "1.txt", days=31)]
        age(self.cases / "jo-submission-1", 31)
        new = [self.upload("case", "jo-submission-2", "x", "b.eml", days=29),
               self.upload("case", "files", "bbb", "b.pdf", days=29), self.upload("mails", "m2", "2.txt", days=29)]
        cleanup.delete_old_uploads()
        self.assertEqual([p.exists() for p in old], [False] * 3)
        self.assertEqual([p.exists() for p in new], [True] * 3)
        self.assertFalse((self.cases / "jo-submission-1").exists())

    def test_the_folder_of_single_files_stays_when_it_looks_old(self):
        self.upload("case", "files", "aaa", "a.pdf", days=31)
        age(self.cases / "files", 31)
        cleanup.delete_old_uploads()
        self.assertEqual(list((self.cases / "files").iterdir()), [])

    def test_feeder_mails_go_one_submission_at_a_time(self):
        old = self.upload("case", "feeder", "sub-1", "m1", "a.eml", days=31)
        age(self.cases / "feeder" / "sub-1", 31)
        new = self.upload("case", "feeder", "sub-2", "m1", "a.eml", days=1)
        cleanup.delete_old_uploads()
        self.assertEqual((old.exists(), new.exists()), (False, True))

    def test_a_folder_with_one_recent_file_stays_whole(self):
        old = self.upload("case", "jo-submission-1", "x", "a.eml", days=40)
        late = old.parent / "late.txt"
        late.write_text("made up")
        age(self.cases / "jo-submission-1", 40)
        os.utime(late)
        cleanup.delete_old_uploads()
        self.assertTrue(old.exists())

    def test_the_setting_is_followed_and_zero_or_nonsense_keeps_everything(self):
        path = self.upload("mails", "m1", "1.txt", days=400)
        for value in (0, -5, True, "7", 1.5, 500):
            with self.subTest(value=value):
                self.keep_days(value)
                cleanup.delete_old_uploads()
                self.assertTrue(path.exists())
        self.keep_days(300)
        cleanup.delete_old_uploads()
        self.assertFalse(path.exists())

    def test_the_file_record_no_longer_points_to_a_deleted_file(self):
        old, new = self.upload("case", "files", "aaa", "a.pdf", days=31), self.upload("case", "files", "bbb", "b.pdf", days=1)
        gone, kept = self.record(old), self.record(new)
        cleanup.delete_old_uploads()
        gone.refresh_from_db()
        kept.refresh_from_db()
        self.assertEqual((gone.tmp_path, kept.tmp_path), ("", str(new)))
        self.assertEqual(CortexJob.get_data_value(gone, "file"), "")  # nothing to send to an analyzer

    def test_a_link_is_removed_without_touching_what_it_points_to(self):
        outside = self.upload("outside", "keep.txt", days=99)
        self.mails.joinpath("link").symlink_to(outside.parent)
        inside = self.upload("mails", "m1", "1.txt", days=99)
        inside.parent.joinpath("link").symlink_to(outside.parent)
        age(self.mails, 99)
        then = time.time() - 99 * DAY
        for link in (self.mails / "link", inside.parent / "link"):
            os.utime(link, (then, then), follow_symlinks=False)
        os.utime(inside.parent, (then, then))
        cleanup.delete_old_uploads()
        self.assertEqual(list(self.mails.iterdir()), [])
        self.assertTrue(outside.exists())

    def test_one_folder_that_cannot_be_deleted_does_not_stop_the_rest(self):
        self.upload("mails", "m1", "1.txt", days=31)
        self.upload("mails", "m2", "1.txt", days=31)
        real, calls = cleanup.shutil.rmtree, []

        def rmtree(path, *args, **kwargs):
            calls.append(path)
            if len(calls) == 1:
                raise PermissionError("no")
            real(path, *args, **kwargs)

        with mock.patch.object(cleanup.shutil, "rmtree", rmtree), self.assertLogs("tasp.cron.cleanup_phishing", "WARNING"):
            cleanup.delete_old_uploads()
        self.assertEqual(len(list(self.mails.iterdir())), 1)

    def test_a_missing_folder_is_fine(self):
        with mock.patch.object(cleanup, "UPLOAD_ROOTS", (self.base / "nowhere",)):
            cleanup.delete_old_uploads()

    def test_it_runs_every_night(self):
        from django.conf import settings
        self.assertIn("tasp.tasks.delete_old_uploads", [e["task"] for e in settings.CELERY_BEAT_SCHEDULE.values()])
