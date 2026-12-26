"""A mail refused for its headers becomes a case that starts no analyzer and is never Safe."""
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from django.test import TestCase

from api.views.investigations import _redo_analysis
from case_handler import ai_recovery
from case_handler.case_utils.case_handler import CaseHandler
from case_handler.models import Case, Result
from common import mail_limits
from cortex_job.cortex_utils.reconciliation import reconcile_case_core
from cortex_job.models import CaseAnalyzerJob
from mail_feeder.global_submission.gsubmission import GlobalSubmissionService
from mail_feeder.global_submission.models import MailSubmissionData

NORMAL = b"From: s@evil.example\nTo: r@corp.example\nSubject: hello\n\nsee http://a.evil.example/x\n"
OVERSIZED = (b"From: s@evil.example\nTo: r@corp.example\nSubject: hello\nX-A: "
             + b"a" * (mail_limits.MAX_HEADER + 1) + b"\n\nbody\n")


class RefusedMailCaseTests(TestCase):
    def submit(self, raw):
        with tempfile.TemporaryDirectory() as tmp:
            workdir = Path(tmp) / "m1"
            workdir.mkdir()
            (workdir / "m1.eml").write_bytes(raw)
            with patch.object(GlobalSubmissionService, "_defer_launch") as launch, \
                    patch("tasp.tasks.reconcile_case.delay") as reconcile:
                GlobalSubmissionService().process_single_email(MailSubmissionData(
                    workdir=str(workdir), filename="m1.eml", email_id="m1", user="rep@corp.example",
                    bucket_name=None, is_submitted=True))
        return Case.objects.get(), launch, reconcile

    def test_a_refused_mail_starts_nothing_and_ends_as_failure(self):
        case, launch, reconcile = self.submit(mail_limits.stand_in(OVERSIZED))
        launch.assert_not_called()
        reconcile.assert_called_once_with(case.id)
        self.assertEqual(case.results_ai, Result.INCONCLUSIVE)
        self.assertFalse(CaseAnalyzerJob.objects.filter(case=case).exists())

        reconcile_case_core(case)
        case.refresh_from_db()
        self.assertEqual(case.results, Result.FAILURE)
        self.assertEqual(case.description, mail_limits.NOT_ANALYZED)

    def test_a_normal_mail_is_launched(self):
        case, launch, _ = self.submit(NORMAL)
        launch.assert_called_once()

    def finalised(self):
        case = self.submit(mail_limits.stand_in(OVERSIZED))[0]
        reconcile_case_core(case)
        case.refresh_from_db()
        return case

    def test_redo_is_refused(self):
        with patch("api.views.investigations.dispatch_case_analysis") as dispatch:
            status, body = _redo_analysis(self.finalised())
        self.assertEqual((status, body["detail"]), (400, mail_limits.NOT_ANALYZED))
        dispatch.delay.assert_not_called()

    def test_the_ai_recovery_sweep_leaves_it_alone(self):
        self.assertEqual(ai_recovery.skip_reason(self.finalised()), "not-analyzed")

    def test_the_web_upload_context_does_not_replace_the_reason(self):
        case = self.finalised()
        handler = CaseHandler.__new__(CaseHandler)
        handler.request = SimpleNamespace(user=case.reporter)
        handler._adopt_mail_case(case, "my note", "")
        case.refresh_from_db()
        self.assertEqual((case.description, case.reporter_context), (mail_limits.NOT_ANALYZED, "my note"))

    def test_nothing_scored_elsewhere_can_change_the_verdict(self):
        def safe_from_shared_reports(case):
            case.results = Result.SAFE

        case = self.submit(mail_limits.stand_in(OVERSIZED))[0]
        with patch("score_process.scoring.cortex_analyzers.reports.CortexAnalyzerReports.get_report",
                   side_effect=safe_from_shared_reports):
            reconcile_case_core(case)
        case.refresh_from_db()
        self.assertEqual((case.results, case.final_score), (Result.FAILURE, 0))
