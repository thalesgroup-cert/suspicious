import os
import sys
import tempfile
import unittest
from unittest import mock

sys.modules["cortex4py"] = mock.MagicMock()
sys.modules["cortex4py.api"] = mock.MagicMock()
sys.modules["cortex4py.controllers"] = mock.MagicMock()
sys.modules["cortex4py.controllers.organizations"] = mock.MagicMock()
sys.modules["cortex4py.controllers.analyzers"] = mock.MagicMock()
sys.modules["magic"] = mock.MagicMock()

from tasp.cron import fetch_emails
from tasp.cron.fetch_emails import _handoff_submission


class HandoffTests(unittest.TestCase):
    def setUp(self):
        kept = tempfile.TemporaryDirectory()
        self.addCleanup(kept.cleanup)
        self.kept = os.path.join(kept.name, "feeder")
        patcher = mock.patch.object(fetch_emails, "FEEDER_UPLOADS", self.kept)
        patcher.start()
        self.addCleanup(patcher.stop)

    def submission(self, d, *names):
        wrapper = os.path.join(d, "u-submission.eml")
        with open(wrapper, "wb") as f:
            f.write(b"From: u@x\r\n\r\nbody")
        for name in names:
            os.makedirs(os.path.join(d, name, "attachments"))
            with open(os.path.join(d, name, "attachments", "a.pdf"), "wb") as f:
                f.write(b"made up")
        return wrapper

    def test_the_files_outlive_the_download_folder(self):
        with tempfile.TemporaryDirectory() as d:
            wrapper = self.submission(d, "260326141159-abc")
            processor = mock.Mock()
            _handoff_submission(d, wrapper, "sub-1", "u@x", processor)
        workdir = processor.process_emails_from_minio_workdir.call_args.args[0]
        self.assertEqual(workdir, os.path.join(self.kept, "sub-1", "260326141159-abc"))
        self.assertTrue(os.path.isfile(os.path.join(workdir, "attachments", "a.pdf")))
        self.assertTrue(os.path.isfile(workdir + ".tar.gz"))  # where the mail archive is looked for

    def test_a_second_try_starts_from_a_clean_folder(self):
        left = os.path.join(self.kept, "sub-1", "260326141159-abc")
        os.makedirs(left)
        with open(os.path.join(left, "extracted.eml"), "wb") as f:
            f.write(b"left by the first try")
        with tempfile.TemporaryDirectory() as d:
            _handoff_submission(d, self.submission(d, "260326141159-abc"), "sub-1", "u@x", mock.Mock())
        self.assertEqual(sorted(os.listdir(left)), ["attachments", "user_submission.eml"])

    def test_a_folder_that_cannot_be_written_does_not_stop_the_mail(self):
        with tempfile.TemporaryDirectory() as d:
            wrapper = self.submission(d, "260326141159-abc")
            processor = mock.Mock()
            with mock.patch.object(fetch_emails.shutil, "copytree", side_effect=PermissionError("no")), \
                    self.assertLogs("tasp.cron.fetch_and_process_emails", "ERROR"):
                _handoff_submission(d, wrapper, "sub-1", "u@x", processor)
            processor.process_emails_from_minio_workdir.assert_called_once_with(
                os.path.join(d, "260326141159-abc"), "sub-1", reported_by="u@x", reporter_note="")

    def test_copies_wrapper_and_invokes_processor_per_email_dir(self):
        with tempfile.TemporaryDirectory() as d:
            wrapper = os.path.join(d, "u-submission.eml")
            with open(wrapper, "wb") as f:
                f.write(b"From: u@x\r\n\r\nbody")
            email_dir = os.path.join(d, "260326141159-abc")
            os.makedirs(email_dir)
            with open(os.path.join(email_dir, "ref.eml"), "wb") as f:
                f.write(b"inner")
            os.makedirs(os.path.join(d, "analysis_0"))

            processor = mock.Mock()
            _handoff_submission(d, wrapper, "bucket-id", "u@x", processor)

            kept = os.path.join(self.kept, "bucket-id", "260326141159-abc")
            self.assertTrue(os.path.exists(os.path.join(kept, "user_submission.eml")))
            processor.process_emails_from_minio_workdir.assert_called_once_with(
                kept, "bucket-id", reported_by="u@x", reporter_note="")

    def test_skips_done_emails_and_marks_each_processed(self):
        with tempfile.TemporaryDirectory() as d:
            wrapper = os.path.join(d, "u-submission.eml")
            with open(wrapper, "wb") as f:
                f.write(b"From: u@x\r\n\r\nbody")
            done_dir = os.path.join(d, "260326141159-abc")
            todo_dir = os.path.join(d, "260326141200-def")
            for p in (done_dir, todo_dir):
                os.makedirs(p)
                with open(os.path.join(p, "ref.eml"), "wb") as f:
                    f.write(b"inner")

            processor = mock.Mock()
            marked = []
            _handoff_submission(
                d, wrapper, "bucket-id", "u@x", processor,
                done_emails={"260326141159-abc"},
                on_email_done=marked.append,
            )

            processor.process_emails_from_minio_workdir.assert_called_once_with(
                os.path.join(self.kept, "bucket-id", "260326141200-def"), "bucket-id", reported_by="u@x", reporter_note="")
            self.assertEqual(os.listdir(os.path.join(self.kept, "bucket-id")).count("260326141159-abc"), 0)
            self.assertEqual(marked, ["260326141200-def"])
