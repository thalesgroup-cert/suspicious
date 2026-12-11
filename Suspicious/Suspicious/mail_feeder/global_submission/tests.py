from unittest import TestCase
from unittest.mock import patch, MagicMock

import django.test

from mail_feeder.global_submission.gsubmission import GlobalSubmissionService
from mail_feeder.global_submission.models import MailSubmissionData
from mail_feeder.global_submission.utils import flatten_id_lists, extract_email_address


def _make_handlers_mock(mock_handlers_cls):
    """
    Module-level helper that builds a Handlers mock with the expected return shapes:
      - handle_artifacts -> ArtifactJobLauncherService-like mock (has dispatch_pending)
      - handle_attachments -> AttachmentDispatchResult-like mock (has .services, .ai_archive)
      - handle_mail_header -> list of intents
      - handle_mail_body -> list of intents
    """
    handlers = mock_handlers_cls.return_value

    artifact_service = MagicMock()
    artifact_service.dispatch_pending = MagicMock()
    handlers.handle_artifacts.return_value = artifact_service

    attachment_result = MagicMock()
    attachment_result.services = []
    attachment_result.ai_archive = None
    attachment_result.ai_missing = False
    handlers.handle_attachments.return_value = attachment_result

    handlers.handle_mail_header.return_value = []
    handlers.handle_mail_body.return_value = []

    return handlers


class GlobalSubmissionServiceTests(TestCase):

    def setUp(self):
        self.service = GlobalSubmissionService()

    def _submission(self, submitted=False):
        return MailSubmissionData(
            email_id="test-email-id",
            filename="mail.eml",
            workdir="/tmp/workdir",
            user="user@test.com",
            bucket_name=None,
            is_submitted=submitted
        )

    def _make_handlers_mock(self, mock_handlers_cls):
        return _make_handlers_mock(mock_handlers_cls)

    # =========================
    # Web submission
    # =========================
    @patch("mail_feeder.global_submission.gsubmission.MailInfoService")
    @patch.object(GlobalSubmissionService, "_handle_common_tasks")
    @patch("mail_feeder.global_submission.gsubmission.EmailHandlerService")
    @patch("mail_feeder.global_submission.fast_metadata.load_email_data")
    def test_process_single_email_web_submission_success(
        self,
        mock_load_email_data,
        mock_email_handler_cls,
        mock_common_tasks,
        mock_mail_info
    ):
        submission = self._submission(submitted=True)

        fake_instance = MagicMock()
        fake_instance.mail_id = "mail-db-id"
        fake_instance.reportedBy = None

        mock_load_email_data.return_value = "parsed-mail"
        mock_email_handler_cls.return_value.handle_mail.return_value = fake_instance

        result = self.service.process_single_email(submission)

        self.assertEqual(result, fake_instance)
        mock_mail_info.return_value.create_mail_info.assert_called_once_with(fake_instance)

    # =========================
    # Handler failure
    # =========================
    @patch.object(GlobalSubmissionService, "finalize_submission")
    @patch("mail_feeder.global_submission.gsubmission.EmailHandlerService")
    @patch("mail_feeder.global_submission.fast_metadata.load_email_data")
    def test_process_single_email_handler_failure_returns_none(
        self,
        mock_load_email_data,
        mock_email_handler_cls,
        mock_finalize,
    ):
        submission = self._submission(submitted=True)

        mock_load_email_data.return_value = "parsed-mail"
        mock_email_handler_cls.return_value.handle_mail.return_value = None

        result = self.service.process_single_email(submission)

        self.assertIsNone(result)
        mock_finalize.assert_not_called()

    # =========================
    # MinIO submission
    # =========================
    @patch("mail_feeder.global_submission.gsubmission.MailInfoService")
    @patch.object(GlobalSubmissionService, "_handle_instance_for_minio")
    @patch("mail_feeder.global_submission.gsubmission.EmailHandlerService")
    @patch("mail_feeder.global_submission.fast_metadata.load_email_data")
    def test_process_single_email_minio_submission_success(
        self,
        mock_load_email_data,
        mock_email_handler_cls,
        mock_minio_handler,
        mock_mail_info
    ):
        submission = self._submission(submitted=False)

        fake_instance = MagicMock()
        fake_instance.mail_id = "mail-db-id"
        fake_instance.reportedBy = None

        mock_load_email_data.return_value = "parsed-mail"
        mock_email_handler_cls.return_value.handle_mail.return_value = fake_instance

        result = self.service.process_single_email(submission)

        self.assertEqual(result, fake_instance)
        mock_mail_info.return_value.create_mail_info.assert_called_once_with(fake_instance)

    # =========================
    # finalize_submission
    # =========================
    @patch.object(GlobalSubmissionService, "_handle_common_tasks")
    def test_finalize_submission(self, m_common):
        instance = MagicMock()
        instance.save = MagicMock()

        config = MagicMock()
        config.user_email = "user@example.com"
        config.workdir = "/tmp/work/email123"

        self.service.finalize_submission(instance, config)

        self.assertEqual(instance.reportedBy, "user@example.com")
        instance.save.assert_called_once()
        m_common.assert_called_once()

    # =========================
    # MinIO helper
    # =========================
    @patch.object(GlobalSubmissionService, "_handle_common_tasks")
    @patch.object(GlobalSubmissionService, "_extract_reported_by_from_user_submission")
    def test_handle_instance_for_minio(self, m_extract, m_common):
        m_extract.return_value = "minio@example.com"

        instance = MagicMock()
        instance.save = MagicMock()

        self.service._handle_instance_for_minio(instance, "email123", "/tmp/work", "")

        self.assertEqual(instance.reportedBy, "minio@example.com")
        instance.save.assert_called_once()
        m_common.assert_called_once()

    @patch.object(GlobalSubmissionService, "_handle_common_tasks")
    @patch.object(GlobalSubmissionService, "_extract_reported_by_from_user_submission")
    def test_the_feeder_path_hands_the_launching_to_a_task(self, m_extract, m_common):
        """The IMAP feeder's scan used to start every analyzer inline: about 1 s per Cortex job and six jobs a case
        made a burst of mails take 6.5 s each to become cases. The case is created, the launch is queued."""
        m_extract.return_value = "minio@example.com"
        self.service._handle_instance_for_minio(MagicMock(), "email123", "/tmp/work", "bucket-1")
        self.assertIs(m_common.call_args.kwargs.get("defer_launch"), True)

    # =========================
    # list_eml_files
    # =========================
    @patch("os.listdir")
    def test_list_eml_files(self, m_listdir):
        m_listdir.return_value = ["a.eml", "b.eml", "x.txt", "pref_1.eml"]

        result = self.service.list_eml_files("/tmp", prefix="pref")

        self.assertEqual(result, ["a.eml", "b.eml"])


class GlobalSubmissionUtilsTests(TestCase):

    def test_flatten_id_lists(self):
        self.assertEqual(flatten_id_lists([1, 2], [3], 4), [1, 2, 3, 4])

    def test_extract_email_address_valid(self):
        self.assertEqual(
            extract_email_address("Alice <alice@example.com>"),
            "alice@example.com"
        )

    def test_extract_email_address_invalid(self):
        self.assertIsNone(extract_email_address("invalid"))


class HandleCommonTasksOrderingTest(django.test.TestCase):
    """Verify dispatch happens strictly after Case creation."""

    @patch("tasp.tasks.reconcile_case")
    @patch("connectors.engines.dispatch")
    @patch("mail_feeder.global_submission.gsubmission.CaseCreatorService")
    @patch("mail_feeder.global_submission.gsubmission.UserCreationService")
    @patch("mail_feeder.global_submission.gsubmission.Handlers")
    def test_create_case_runs_before_dispatch_pending(
        self, mock_handlers_cls, mock_user_cls, mock_case_cls, mock_cortex_cls,
        mock_reconcile,
    ):
        from django.contrib.auth import get_user_model
        User = get_user_model()
        real_user = User.objects.create_user(username="ordering_test_user", password="x")

        handlers_mock = _make_handlers_mock(mock_handlers_cls)
        mock_user_cls.return_value.get_or_create_user.return_value = real_user

        order_log = []
        fake_case = MagicMock()
        fake_case.id = 42
        mock_case_cls.return_value.create_case.side_effect = lambda *a, **kw: (
            order_log.append("create_case") or fake_case
        )

        artifact_svc = handlers_mock.handle_artifacts.return_value
        artifact_svc.dispatch_pending.side_effect = lambda case: order_log.append("artifact_dispatch")

        att_svc = MagicMock()
        att_svc.dispatch_pending.side_effect = lambda case: order_log.append("attachment_dispatch")
        handlers_mock.handle_attachments.return_value.services = [att_svc]

        service = GlobalSubmissionService()
        instance = MagicMock()
        instance.reportedBy = "x@example.com"
        instance.mail_id = "m1"
        service._handle_common_tasks(instance, "email-1", "mail.zip", "bucket")

        self.assertEqual(order_log[0], "create_case")
        self.assertIn("artifact_dispatch", order_log[1:])
        self.assertIn("attachment_dispatch", order_log[1:])
        self.assertIsNotNone(fake_case.dispatched_at)
        fake_case.save.assert_any_call(update_fields=["dispatched_at"])
        mock_reconcile.delay.assert_called_once_with(42)


class DeferredLaunchTest(django.test.TestCase):
    """The web mail upload must not launch Cortex jobs inside the request.

    Regression: launching every job inline took longer than the 120 s gunicorn
    timeout on a link-heavy mail. The worker was killed mid-launch (AI job last,
    never started) and the user got "Internal Server Error".
    """

    @patch("mail_feeder.global_submission.gsubmission.dispatch_mail_ai")
    @patch("tasp.tasks.reconcile_case")
    @patch("tasp.tasks.dispatch_case_analysis")
    @patch("connectors.engines.dispatch")
    @patch("mail_feeder.global_submission.gsubmission.CaseCreatorService")
    @patch("mail_feeder.global_submission.gsubmission.UserCreationService")
    @patch("mail_feeder.global_submission.gsubmission.Handlers")
    def test_defer_launch_queues_the_task_instead_of_launching(
        self, mock_handlers_cls, mock_user_cls, mock_case_cls, mock_cortex_cls,
        mock_dispatch, mock_reconcile, mock_queue,
    ):
        from django.contrib.auth import get_user_model
        from ip_process.models import IP

        user = get_user_model().objects.create_user(username="defer_u", password="x")
        mock_user_cls.return_value.get_or_create_user.return_value = user
        ip = IP.objects.create(address="203.0.113.7")
        handlers = _make_handlers_mock(mock_handlers_cls)
        handlers.handle_artifacts.return_value.pending_dispatch_intents = [(ip, "ip")]
        handlers.handle_mail_body.return_value = [("/tmp/m/body.txt", "mail_body")]
        ai_archive = IP.objects.create(address="203.0.113.8")
        handlers.handle_attachments.return_value.ai_archive = ai_archive
        case = MagicMock()
        case.id = 7
        mock_case_cls.return_value.create_case.return_value = case
        instance = MagicMock()
        instance.reportedBy = "x@example.com"

        with self.captureOnCommitCallbacks(execute=True):
            GlobalSubmissionService()._handle_common_tasks(
                instance, "email-1", "mail.tar.gz", "", defer_launch=True
            )

        mock_cortex_cls.assert_not_called()
        mock_queue.assert_not_called()
        mock_dispatch.delay.assert_called_once_with(
            7,
            [
                ("ip_process.ip", ip.pk, "ip"),
                ("__path__", "/tmp/m/body.txt", "mail_body"),
                ("ip_process.ip", ai_archive.pk, "ai_archive"),
            ],
            use_sender_domain=True,
        )
        mock_reconcile.delay.assert_not_called()


class InlineAiHandOffTest(django.test.TestCase):
    """The inline mail path hands a mail with a readable archive to the mail_ai provider."""

    def run_inline(self, ai_archive, ai_missing=False):
        from django.contrib.auth import get_user_model

        user = get_user_model().objects.create_user(username="inline_ai_u", password="x")
        case = MagicMock()
        case.id = 9
        order = []
        gs = "mail_feeder.global_submission.gsubmission"
        with patch("tasp.tasks.reconcile_case"), \
                patch("connectors.engines.dispatch") as cortex_cls, \
                patch(f"{gs}.CaseCreatorService") as case_cls, \
                patch(f"{gs}.UserCreationService") as user_cls, \
                patch(f"{gs}.Handlers") as handlers_cls:
            handlers = _make_handlers_mock(handlers_cls)
            handlers.handle_mail_body.return_value = [("/tmp/m/body.txt", "mail_body")]
            handlers.handle_attachments.return_value.ai_archive = ai_archive
            handlers.handle_attachments.return_value.ai_missing = ai_missing
            user_cls.return_value.get_or_create_user.return_value = user
            case_cls.return_value.create_case.return_value = case
            cortex_cls.side_effect = lambda **_: order.append("jobs")
            instance = MagicMock()
            instance.reportedBy = "x@example.com"
            GlobalSubmissionService()._handle_common_tasks(instance, "email-1", "mail.tar.gz", "")
        return case, cortex_cls, order

    @patch("mail_feeder.global_submission.gsubmission.dispatch_mail_ai")
    def test_a_readable_archive_hands_the_case_over_once_after_the_cortex_jobs(self, mock_queue):
        order = []
        mock_queue.side_effect = lambda *a: order.append("ai")
        case, _, jobs = self.run_inline(MagicMock())
        mock_queue.assert_called_once_with(case)
        self.assertEqual(jobs + order, ["jobs", "ai"])

    @patch("mail_feeder.global_submission.gsubmission.dispatch_mail_ai")
    def test_no_archive_hands_nothing_over(self, mock_queue):
        self.run_inline(None)
        mock_queue.assert_not_called()

    @patch("mail_feeder.global_submission.gsubmission.dispatch_mail_ai",
           side_effect=RuntimeError("boom"))
    def test_a_failed_hand_off_still_marks_the_case_dispatched(self, mock_queue):
        case, _, _ = self.run_inline(MagicMock())
        mock_queue.assert_called_once()
        case.save.assert_any_call(update_fields=["dispatched_at"])

    def test_without_a_provider_nothing_is_queued_and_no_cortex_ai_job_runs(self):
        from cortex_job.models import CaseAnalyzerJob

        case, cortex, _ = self.run_inline(MagicMock())
        self.assertFalse(CaseAnalyzerJob.objects.exists())
        # The mail body, then the AI hand-off (dispatch_mail_ai), which starts nothing here.
        self.assertEqual([c.kwargs["data_type"] for c in cortex.call_args_list], ["mail_body", "mail_archive"])
        self.assertEqual(case.results_ai, "Inconclusive")
        case.save.assert_any_call(update_fields=["results_ai"])

    @patch("mail_feeder.global_submission.gsubmission.mark_ai_missing")
    def test_an_archive_row_without_a_file_marks_the_ai_missing(self, mark):
        # The Cortex path marked it Inconclusive: the archive row existed, no AI job ever ran.
        case, _, _ = self.run_inline(None, ai_missing=True)
        mark.assert_called_once_with(case)

    @patch("mail_feeder.global_submission.gsubmission.mark_ai_missing")
    def test_a_mail_without_an_archive_keeps_the_ai_default(self, mark):
        self.run_inline(None)
        mark.assert_not_called()


class HandleAttachmentsAiArchiveTest(django.test.TestCase):
    """The real Handlers.handle_attachments decides between ai_archive and ai_missing."""

    def setUp(self):
        from django.utils import timezone
        from mail_feeder.models import Mail

        self.mail = Mail.objects.create(
            subject="s", reportedBy="r", date=timezone.now(), to="t", mail_id="m-att"
        )

    def handle(self, mail_zip="/tmp/mail.tar.gz"):
        from mail_feeder.global_submission.handlers import Handlers

        return Handlers().handle_attachments(self.mail, mail_zip)

    def test_an_archive_with_a_file_is_handed_to_the_ai(self):
        from file_process.models import File
        from hash_process.models import Hash
        from mail_feeder.models import MailArchive

        file = File.objects.create(linked_hash=Hash.objects.create(value="h-att"), tmp_path="m.tgz")
        archive = MailArchive.objects.create(mail=self.mail, archive=file)
        result = self.handle()
        self.assertEqual(result.ai_archive, archive)
        self.assertFalse(result.ai_missing)

    def test_an_archive_row_without_a_file_marks_the_ai_missing(self):
        from mail_feeder.models import MailArchive

        MailArchive.objects.create(mail=self.mail, archive=None)
        result = self.handle()
        self.assertIsNone(result.ai_archive)
        self.assertTrue(result.ai_missing)

    def test_no_archive_sets_neither(self):
        result = self.handle(mail_zip=None)
        self.assertIsNone(result.ai_archive)
        self.assertFalse(result.ai_missing)
