from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils import timezone

from case_handler.lifecycle import LifecycleState
from case_handler.models import Case, CaseVerdict, Result, record_verdict
from cortex_job.cortex_utils.reconciliation import reconcile_case_core


class RecordVerdictTests(TestCase):
    def setUp(self):
        user = get_user_model().objects.create_user(username="cv_u", password="x")
        self.case = Case.objects.create(
            description="", reporter=user, results=Result.SUSPICIOUS, final_score=6.5, final_confidence=0.8,
        )

    def test_it_copies_the_current_verdict_and_defaults_to_initial(self):
        row = record_verdict(self.case)
        self.assertEqual((row.reason, row.results, row.score, row.confidence, row.sources),
                         ("initial", "Suspicious", 6.5, 0.8, {}))

    def test_history_is_ordered_and_leaves_the_case_alone(self):
        record_verdict(self.case)
        self.case.results, self.case.final_score = Result.DANGEROUS, 9.0
        record_verdict(self.case, CaseVerdict.Reason.RECHECK, {"urls": ["https://x.test/"]})
        self.assertEqual([v.results for v in self.case.verdicts.all()], ["Suspicious", "Dangerous"])
        self.assertEqual(self.case.verdicts.last().sources, {"urls": ["https://x.test/"]})

    def test_deleting_the_case_deletes_its_history(self):
        record_verdict(self.case)
        self.case.delete()
        self.assertEqual(CaseVerdict.objects.count(), 0)


class FinaliseWritesTheFirstVerdictTests(TestCase):
    def setUp(self):
        user = get_user_model().objects.create_user(username="cv_r", password="x")
        self.case = Case.objects.create(
            description="", reporter=user, lifecycle_state=LifecycleState.ANALYZING,
            results=Result.SAFE, final_score=1.0, final_confidence=0.9, dispatched_at=timezone.now(),
        )

    @patch("cortex_job.cortex_utils.reconciliation.ingest_derived_observables", return_value=0)
    @patch("cortex_job.cortex_utils.reconciliation.finalise")
    def test_one_initial_row_when_the_case_finalises(self, _fin, _ing):
        reconcile_case_core(self.case)
        self.assertEqual(list(self.case.verdicts.values_list("reason", "results")), [("initial", "Safe")])
        reconcile_case_core(self.case)  # terminal: nothing more is written
        self.assertEqual(self.case.verdicts.count(), 1)
