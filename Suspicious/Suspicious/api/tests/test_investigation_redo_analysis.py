import os
import tempfile
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.test import TestCase
from django.urls import reverse
from rest_framework.test import APIClient

from case_handler.lifecycle import LifecycleState
from case_handler.models import Case, CaseHasFileOrMail, CaseHasNonFileIocs, Result
from cortex_job.models import Analyzer, AnalyzerReport
from file_process.models import File
from hash_process.models import Hash
from url_process.models import URL

User = get_user_model()


def _make_user(username, *, groups=()):
    user = User.objects.create_user(username=username, password="pw-12345")
    for name in groups:
        group, _ = Group.objects.get_or_create(name=name)
        user.groups.add(group)
    return user


class InvestigationRedoAnalysisTest(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.reporter = _make_user("redo_reporter")
        self.analyst = _make_user("redo_analyst", groups=["CERT"])
        self.url = URL.objects.create(address="http://example.com")

    def _make_case(self, lifecycle_state):
        # ponytail: CaseHasNonFileIocs.case is a required FK (see
        # case_handler/migrations/0001_initial.py), so the case must exist
        # before the iocs row, then get linked back — matches the pattern
        # every other test in this repo uses (e.g. cortex_job/tests/
        # test_case_targets.py), not create(nonFileIocs=...) up front.
        case = Case.objects.create(
            reporter=self.reporter, description="", lifecycle_state=lifecycle_state,
        )
        iocs = CaseHasNonFileIocs.objects.create(case=case, url=self.url)
        case.nonFileIocs = iocs
        case.save()
        return case

    def _redo_url(self, case):
        return reverse("investigation-redo-analysis", kwargs={"case_id": case.id})

    def test_reporter_forbidden(self):
        case = self._make_case(LifecycleState.FINALIZED)
        self.client.force_authenticate(self.reporter)
        resp = self.client.post(self._redo_url(case))
        self.assertEqual(resp.status_code, 403)

    def test_non_terminal_case_returns_409(self):
        case = self._make_case(LifecycleState.ANALYZING)
        self.client.force_authenticate(self.analyst)
        resp = self.client.post(self._redo_url(case))
        self.assertEqual(resp.status_code, 409)
        case.refresh_from_db()
        self.assertEqual(case.lifecycle_state, LifecycleState.ANALYZING)

    @patch("api.views.investigations.dispatch_case_analysis")
    def test_a_case_whose_file_is_gone_keeps_its_verdict(self, mock_dispatch):
        for path in ("", "/app/case/feeder/gone/invoice.pdf", "emailAnalysis/gone/invoice.pdf"):
            with self.subTest(path=path):
                self._refused_for_its_file(path, mock_dispatch)

    @patch("api.views.investigations.dispatch_case_analysis")
    def test_a_case_whose_file_is_there_is_redone(self, mock_dispatch):
        with tempfile.NamedTemporaryFile() as stored:
            case = self._file_case(stored.name)
            self.client.force_authenticate(self.analyst)
            self.assertEqual(self.client.post(self._redo_url(case)).status_code, 202)
        mock_dispatch.delay.assert_called_once()

    def _file_case(self, path):
        case = self._make_case(LifecycleState.FINALIZED)
        stored = File.objects.create(
            linked_hash=Hash.objects.create(value=os.urandom(32).hex()), file_path="invoice.pdf", tmp_path=path,
            other_names="")
        link = CaseHasFileOrMail.objects.create(case=case, file=stored)
        Case.objects.filter(pk=case.pk).update(fileOrMail=link, results=Result.DANGEROUS, final_score=9)
        return case

    def _refused_for_its_file(self, path, mock_dispatch):
        case = self._file_case(path)
        self.client.force_authenticate(self.analyst)
        resp = self.client.post(self._redo_url(case))

        self.assertEqual(resp.status_code, 400)
        self.assertIn("no longer on the server", resp.data["detail"])
        mock_dispatch.delay.assert_not_called()
        case.refresh_from_db()
        self.assertEqual((case.results, case.final_score, case.lifecycle_state),
                         (Result.DANGEROUS, 9, LifecycleState.FINALIZED))

    @patch("api.views.investigations.dispatch_case_analysis")
    def test_finalized_case_dispatches_and_resets(self, mock_dispatch):
        case = self._make_case(LifecycleState.FINALIZED)
        case.results = Result.DANGEROUS
        case.score = 9
        case.final_score = 9
        case.description = "old verdict"
        case.save()

        self.client.force_authenticate(self.analyst)
        resp = self.client.post(self._redo_url(case))

        self.assertEqual(resp.status_code, 202)
        self.assertEqual(resp.data["dispatched"], 1)

        mock_dispatch.delay.assert_called_once()
        called_case_id, called_intents = mock_dispatch.delay.call_args[0]
        self.assertEqual(called_case_id, case.id)
        self.assertEqual(called_intents, [("url_process.url", self.url.id, "url")])

        case.refresh_from_db()
        self.assertEqual(case.lifecycle_state, LifecycleState.ANALYZING)
        self.assertEqual(case.results, Result.INCONCLUSIVE)
        self.assertEqual(case.score, 0)
        self.assertEqual(case.final_score, 0)
        self.assertEqual(case.description, "")

    @patch("api.views.investigations.dispatch_case_analysis")
    def test_contested_case_can_redo(self, mock_dispatch):
        case = self._make_case(LifecycleState.CONTESTED)
        self.client.force_authenticate(self.analyst)
        resp = self.client.post(self._redo_url(case))
        self.assertEqual(resp.status_code, 202)
        case.refresh_from_db()
        self.assertEqual(case.lifecycle_state, LifecycleState.ANALYZING)

    def test_case_with_no_targets_returns_400(self):
        case = Case.objects.create(
            reporter=self.reporter, description="", lifecycle_state=LifecycleState.FINALIZED,
        )
        self.client.force_authenticate(self.analyst)
        resp = self.client.post(self._redo_url(case))
        self.assertEqual(resp.status_code, 400)

    @patch("api.views.investigations.dispatch_case_analysis")
    def test_old_analyzer_reports_are_not_deleted(self, mock_dispatch):
        case = self._make_case(LifecycleState.FINALIZED)
        analyzer = Analyzer.objects.create(name="YARA", analyzer_cortex_id="yara-1")
        AnalyzerReport.objects.create(
            cortex_job_id="job-1", type="url", status="Success", analyzer=analyzer,
            url=self.url, level="info", confidence=1, score=1,
            report_summary={}, report_taxonomy={}, report_full={},
        )
        self.client.force_authenticate(self.analyst)
        self.client.post(self._redo_url(case))
        self.assertEqual(AnalyzerReport.objects.count(), 1)


class RedoRunsTheMailAiTest(TestCase):
    """A first submission hands a mail with a readable archive to the AI classifier; a redo must too.
    Otherwise a case whose first AI job failed stays "analysis incomplete" whatever the analyst does."""

    def setUp(self):
        from cortex_job.cortex_utils.case_targets import collect_case_targets  # noqa: F401 (the redo reads it)
        from case_handler.models import CaseHasFileOrMail
        from hash_process.models import Hash
        from file_process.models import File
        from mail_feeder.models import Mail, MailArchive
        from django.utils import timezone

        self.client = APIClient()
        self.analyst = _make_user("redo_ai_analyst", groups=["CERT"])
        reporter = _make_user("redo_ai_reporter")
        self.case = Case.objects.create(
            reporter=reporter, description="", lifecycle_state=LifecycleState.FINALIZED,
            results=Result.INCONCLUSIVE, results_ai=Result.INCONCLUSIVE,
        )
        self.url = URL.objects.create(address="http://example.com/ai")
        self.case.nonFileIocs = CaseHasNonFileIocs.objects.create(case=self.case, url=self.url)
        self.mail = Mail.objects.create(subject="s", reportedBy="r", date=timezone.now(), to="t", mail_id="redo-ai-1")
        self.case.fileOrMail = CaseHasFileOrMail.objects.create(case=self.case, mail=self.mail)
        self.case.save()
        self.file = File.objects.create(linked_hash=Hash.objects.create(value="ab" * 32), file_path="a.tar.gz",
                                        tmp_path="", other_names="")
        self._archive = (MailArchive, self.mail)

    def _redo(self):
        self.client.force_authenticate(self.analyst)
        return self.client.post(reverse("investigation-redo-analysis", kwargs={"case_id": self.case.id}))

    @patch("api.views.investigations.dispatch_case_analysis")
    def test_a_mail_with_a_readable_archive_is_handed_to_the_ai_last(self, dispatch):
        from tasp.tasks import AI_ARCHIVE_INTENT

        MailArchive, mail = self._archive
        archive = MailArchive.objects.create(mail=mail, archive=self.file)
        self.assertEqual(self._redo().status_code, 202)
        intents = dispatch.delay.call_args[0][1]
        self.assertEqual(intents[-1], ("mail_feeder.mailarchive", archive.pk, AI_ARCHIVE_INTENT))

    @patch("api.views.investigations.dispatch_case_analysis")
    def test_no_archive_or_an_archive_without_a_file_means_no_ai_intent(self, dispatch):
        MailArchive, mail = self._archive
        self._redo()
        self.assertNotIn("ai_archive", [i[2] for i in dispatch.delay.call_args[0][1]])
        MailArchive.objects.create(mail=mail, archive=None)
        Case.objects.filter(pk=self.case.pk).update(lifecycle_state=LifecycleState.FINALIZED)
        self._redo()
        self.assertNotIn("ai_archive", [i[2] for i in dispatch.delay.call_args[0][1]])

    @patch("api.views.investigations.dispatch_case_analysis")
    def test_a_case_without_a_mail_is_unchanged(self, dispatch):
        other = Case.objects.create(reporter=self.case.reporter, description="", lifecycle_state=LifecycleState.FINALIZED)
        other.nonFileIocs = CaseHasNonFileIocs.objects.create(case=other, url=self.url)
        other.save()
        self.client.force_authenticate(self.analyst)
        self.client.post(reverse("investigation-redo-analysis", kwargs={"case_id": other.id}))
        self.assertEqual(dispatch.delay.call_args[0][1], [("url_process.url", self.url.id, "url")])

    def test_the_task_hands_the_redone_case_to_the_ai(self):
        """End to end through dispatch_case_analysis: the intent resolves and dispatch_mail_ai runs for the case."""
        MailArchive, mail = self._archive
        MailArchive.objects.create(mail=mail, archive=self.file)
        self.client.force_authenticate(self.analyst)
        with patch("ai_model.mailinfo.dispatch_mail_ai") as ai, \
                patch("connectors.engines.dispatch", return_value=[]), \
                patch("tasp.tasks.reconcile_case"), \
                self.captureOnCommitCallbacks(execute=True):
            self.assertEqual(self._redo().status_code, 202)
        ai.assert_called_once()
        self.assertEqual(ai.call_args[0][0].pk, self.case.pk)
