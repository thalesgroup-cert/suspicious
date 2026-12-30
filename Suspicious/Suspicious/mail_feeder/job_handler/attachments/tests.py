from unittest.mock import MagicMock, patch
from django.contrib.auth import get_user_model
from django.test import SimpleTestCase, TestCase

from case_handler.models import Case
from mail_feeder.job_handler.attachments.attachments import AttachmentJobLauncherService


class AttachmentDispatchPendingTest(TestCase):
    def setUp(self):
        User = get_user_model()
        self.reporter = User.objects.create_user(
            username="attachment_dispatch_user", password="x"
        )
        self.case = Case.objects.create(
            status="On Going", description="", reporter=self.reporter
        )
        self.service = AttachmentJobLauncherService()
        self.file = MagicMock(name="file_model")
        self.hash = MagicMock(name="hash_model")
        self.service.pending_dispatch_intents = [
            (self.file, "file"),
            (self.hash, "hash"),
        ]

    @patch("connectors.engines.dispatch")
    def test_dispatches_file_and_hash_with_case(self, mock_cortex_cls):
        mock_cortex = mock_cortex_cls
        mock_cortex.return_value = [1, 2]
        result = self.service.dispatch_pending(self.case)

        self.assertEqual(mock_cortex.call_count, 2)
        mock_cortex.assert_any_call(self.file, "file", case=self.case)
        mock_cortex.assert_any_call(self.hash, "hash", case=self.case)
        self.assertEqual(self.service.pending_dispatch_intents, [])
        self.assertEqual(sorted(result), [1, 1, 2, 2])

    @patch("connectors.engines.dispatch")
    def test_exception_swallowed_intents_cleared(self, mock_cortex_cls):
        mock_cortex_cls.side_effect = Exception("boom")
        result = self.service.dispatch_pending(self.case)
        self.assertEqual(result, [])
        self.assertEqual(self.service.pending_dispatch_intents, [])


MOD = "mail_feeder.job_handler.attachments.attachments"


class AllowListedPathTest(SimpleTestCase):
    def _run(self, path):
        file_model = MagicMock(tmp_path=path)
        with patch(f"{MOD}.AllowListFile") as listed:
            listed.objects.filter.return_value.exists.return_value = True
            AttachmentJobLauncherService()._process_jobs_or_allowlist(file_model, MagicMock())
        return file_model.tmp_path

    def test_a_tmp_path_comes_back_as_it_was(self):
        self.assertEqual(self._run("/tmp/upload.bin"), "/tmp/upload.bin")

    def test_a_full_path_outside_tmp_is_left_alone(self):
        self.assertEqual(self._run("/app/case/files/tmp/a.bin"), "/app/case/files/tmp/a.bin")
