"""A case says so when a file never reached a file analyzer."""
from django.contrib.auth import get_user_model
from django.test import TestCase

from case_handler.models import Case
from cortex_job.cortex_utils.aggregate import NOT_STARTED, unread_files
from cortex_job.cortex_utils.reconciliation import finalise
from cortex_job.models import Analyzer, AnalyzerReport, CaseAnalyzerJob
from file_process.models import File
from hash_process.models import Hash

SENTENCE = "could not be sent to the file analyzers"


class UnreadFilesTests(TestCase):
    def setUp(self):
        user = get_user_model().objects.create_user(username="reporter@meridian.example")
        self.case = Case.objects.create(reporter=user, description="")
        self.file = File.objects.create(linked_hash=Hash.objects.create(value="b" * 64), file_path="x.pdf",
                                        tmp_path="/gone", other_names="")

    def job(self, name, status, job_id):
        analyzer = Analyzer.objects.create(name=name, analyzer_cortex_id=name)
        report = AnalyzerReport.objects.create(
            cortex_job_id=job_id, type="file", analyzer=analyzer, status=status, file=self.file, level="info",
            confidence=0, score=0, report_summary={}, report_full={}, report_taxonomy={})
        CaseAnalyzerJob.objects.create(case=self.case, cortex_job_id=job_id, analyzer=analyzer,
                                       analyzer_report=report, status=status)

    def description(self):
        finalise(self.case)
        return self.case.description

    def test_a_file_no_analyzer_could_open_is_named_in_the_description(self):
        self.job("FileInfo", "Failure", NOT_STARTED + "1")
        self.job("Yara", "Failure", NOT_STARTED + "2")
        self.assertEqual(unread_files(self.case), 1)
        self.assertIn(SENTENCE, self.description())

    def test_not_when_one_analyzer_read_it(self):
        self.job("FileInfo", "Failure", NOT_STARTED + "1")
        self.job("Yara", "Success", "j2")
        self.assertNotIn(SENTENCE, self.description())

    def test_not_when_the_same_file_was_read_for_another_case(self):
        self.job("FileInfo", "Failure", NOT_STARTED + "1")
        self.job("Yara", "Success", "j2")
        CaseAnalyzerJob.objects.filter(cortex_job_id="j2").delete()  # its report stays, and counts for this case too
        self.assertNotIn(SENTENCE, self.description())

    def test_not_for_an_analyzer_that_started_and_failed(self):
        self.job("FileInfo", "Failure", "j1")
        self.assertNotIn(SENTENCE, self.description())
