"""GET /api/operations/analyzers/: per-analyzer job health and the latest failures, for operators (manage_settings)."""
from datetime import timedelta

from django.contrib.auth.models import Group, User
from django.test import TestCase, override_settings
from django.utils import timezone
from rest_framework.test import APIClient

from case_handler.models import Case
from cortex_job.models import Analyzer, CaseAnalyzerJob

URL = "/api/operations/analyzers/"


def _job(case, analyzer, status, age_hours=1, n=[0]):
    n[0] += 1
    job = CaseAnalyzerJob.objects.create(case=case, analyzer=analyzer, cortex_job_id=f"j{n[0]}", status=status)
    stamp = timezone.now() - timedelta(hours=age_hours)
    CaseAnalyzerJob.objects.filter(pk=job.pk).update(
        created_at=stamp, completed_at=None if status in CaseAnalyzerJob.PENDING_STATUSES else stamp)
    return job


@override_settings(ROOT_URLCONF="suspicious.urls")
class OperationsAnalyzersTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.cert = User.objects.create_user("cert", "c@x.io", "pw-12345")
        cls.cert.groups.add(Group.objects.get_or_create(name="CERT")[0])
        cls.ciso = User.objects.create_user("ciso", "d@x.io", "pw-12345")
        cls.ciso.groups.add(Group.objects.get_or_create(name="CISO")[0])
        cls.case = Case.objects.create(description="d", reporter=cls.cert)
        cls.vt = Analyzer.objects.create(name="VT", analyzer_cortex_id="vt")
        cls.yara = Analyzer.objects.create(name="Yara", analyzer_cortex_id="yara")

    def _get(self, user):
        client = APIClient()
        client.force_authenticate(user)
        return client.get(URL)

    def _row(self, name):
        body = self._get(self.cert).json()
        return next(a for a in body["analyzers"] if a["name"] == name)

    def test_only_operators_may_read_it(self):
        self.assertEqual(self._get(self.cert).status_code, 200)
        self.assertEqual(self._get(self.ciso).status_code, 403)
        self.assertEqual(APIClient().get(URL).status_code, 401)

    def test_counts_jobs_and_failures_per_window(self):
        _job(self.case, self.vt, "Success", age_hours=2)
        _job(self.case, self.vt, "Failure", age_hours=3)
        _job(self.case, self.vt, "Failure", age_hours=48)   # inside 7 days, outside 24 hours
        _job(self.case, self.vt, "Failure", age_hours=24 * 9)  # outside both
        row = self._row("VT")
        self.assertEqual((row["jobs_24h"], row["failed_24h"]), (2, 1))
        self.assertEqual((row["jobs_7d"], row["failed_7d"]), (3, 2))

    def test_an_analyzer_with_no_jobs_is_listed_with_zeros_and_no_dates(self):
        row = self._row("Yara")
        self.assertEqual((row["jobs_24h"], row["jobs_7d"], row["pending"]), (0, 0, 0))
        self.assertIsNone(row["last_success_at"])
        self.assertIsNone(row["last_failure_at"])
        self.assertIsNone(row["oldest_pending_at"])

    def test_pending_count_and_oldest_pending(self):
        _job(self.case, self.vt, "InProgress", age_hours=5)
        _job(self.case, self.vt, "Waiting", age_hours=1)
        row = self._row("VT")
        self.assertEqual(row["pending"], 2)
        oldest = timezone.now() - timedelta(hours=5)
        self.assertLess(abs((timezone.datetime.fromisoformat(row["oldest_pending_at"]) - oldest).total_seconds()), 5)

    def test_last_success_and_last_failure(self):
        _job(self.case, self.vt, "Success", age_hours=10)
        _job(self.case, self.vt, "Success", age_hours=4)
        _job(self.case, self.vt, "Failure", age_hours=2)
        row = self._row("VT")
        self.assertIsNotNone(row["last_success_at"])
        self.assertGreater(row["last_failure_at"], row["last_success_at"])

    def test_latest_failures_are_newest_first_with_the_case_and_capped(self):
        for hours in range(1, 31):
            _job(self.case, self.yara, "Failure", age_hours=hours)
        _job(self.case, self.yara, "Success", age_hours=1)
        failures = self._get(self.cert).json()["failures"]
        self.assertEqual(len(failures), 25)
        self.assertEqual(failures[0]["case_id"], self.case.pk)
        self.assertEqual(failures[0]["analyzer"], "Yara")
        stamps = [f["completed_at"] for f in failures]
        self.assertEqual(stamps, sorted(stamps, reverse=True))
        self.assertTrue(all(f["status"] == "Failure" for f in failures))

    def test_failures_older_than_seven_days_are_not_listed(self):
        _job(self.case, self.vt, "Failure", age_hours=24 * 9)
        self.assertEqual(self._get(self.cert).json()["failures"], [])
