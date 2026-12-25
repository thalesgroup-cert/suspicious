"""GET /api/operations/analyzers/: per-analyzer job health and the latest failures, for operators (manage_settings)."""
from datetime import timedelta
from unittest import mock

from django.contrib.auth.models import Group, User
from django.db import connection
from django.test import TestCase, override_settings
from django.test.utils import CaptureQueriesContext
from django.utils import timezone
from rest_framework.test import APIClient

from case_handler.models import Case
from cortex_job.models import Analyzer, AnalyzerReport, CaseAnalyzerJob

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

    def _report(self, analyzer, age_hours):
        report = AnalyzerReport.objects.create(
            analyzer=analyzer, status="Success", type="url", report_summary={}, report_taxonomy=[], report_full={}, confidence=0, score=0)
        stamp = timezone.now() - timedelta(hours=age_hours)
        AnalyzerReport.objects.filter(pk=report.pk).update(creation_date=stamp)
        return stamp

    def _near(self, iso, expected):
        self.assertLess(abs((timezone.datetime.fromisoformat(iso) - expected).total_seconds()), 5)

    def test_last_success_is_when_a_report_was_made_and_last_failure_the_newest_failed_job(self):
        self._report(self.vt, 10)
        newest = self._report(self.vt, 4)
        _job(self.case, self.vt, "Failure", age_hours=7)
        _job(self.case, self.vt, "Failure", age_hours=2)
        row = self._row("VT")
        self._near(row["last_success_at"], newest)
        self._near(row["last_failure_at"], timezone.now() - timedelta(hours=2))

    def test_a_deferred_job_has_no_report_and_still_counts_as_a_success(self):
        ai = Analyzer.objects.create(name="AI", analyzer_cortex_id="ai", source="ai_model")
        _job(self.case, ai, "Success", age_hours=5)
        _job(self.case, ai, "Success", age_hours=3)
        self._near(self._row("AI")["last_success_at"], timezone.now() - timedelta(hours=3))

    def test_a_job_whose_report_was_purged_does_not_move_last_success(self):
        old = self._report(self.vt, 30)
        _job(self.case, self.vt, "Success", age_hours=1)  # its report is gone (retention), not deferred
        self._near(self._row("VT")["last_success_at"], old)

    def test_a_reused_result_is_not_a_new_job_and_does_not_refresh_last_success(self):
        old = self._report(self.vt, 30)
        report = AnalyzerReport.objects.get()
        other = Case.objects.create(description="o", reporter=self.cert)
        for case in (self.case, other):  # one real run, then the same job id handed to a second case
            job = _job(case, self.vt, "Success", age_hours=1)
            CaseAnalyzerJob.objects.filter(pk=job.pk).update(cortex_job_id="shared", analyzer_report=report)
        _job(self.case, self.vt, "Failure", age_hours=1)
        row = self._row("VT")
        self.assertEqual((row["jobs_24h"], row["failed_24h"]), (2, 1))
        self._near(row["last_success_at"], old)

    def test_pending_and_deleted_jobs_are_not_in_the_failure_rate(self):
        _job(self.case, self.vt, "Success", age_hours=1)
        _job(self.case, self.vt, "InProgress", age_hours=1)
        _job(self.case, self.vt, "Deleted", age_hours=1)
        row = self._row("VT")
        self.assertEqual((row["jobs_24h"], row["failed_24h"], row["pending"]), (1, 0, 1))

    def _failed_after(self, analyzer, waited):
        job = _job(self.case, analyzer, "Failure", age_hours=5)
        started = CaseAnalyzerJob.objects.get(pk=job.pk).created_at
        CaseAnalyzerJob.objects.filter(pk=job.pk).update(completed_at=started + waited)

    def test_a_job_the_system_gave_up_on_is_counted_apart_from_an_error(self):
        self._failed_after(self.vt, timedelta(minutes=2))          # the analyzer reported an error
        self._failed_after(self.vt, timedelta(hours=2, minutes=5))  # fail_stale_jobs, past the 7200 s default
        row = self._row("VT")
        self.assertEqual((row["failed_24h"], row["timed_out_24h"], row["timed_out_7d"]), (2, 1, 1))
        flags = sorted(f["timed_out"] for f in self._get(self.cert).json()["failures"])
        self.assertEqual(flags, [False, True])

    def test_the_stale_timeout_is_the_one_of_the_analyzers_engine(self):
        self._failed_after(self.vt, timedelta(minutes=40))
        with mock.patch("api.views.operations.stale_timeout", return_value=1800):
            self.assertEqual(self._row("VT")["timed_out_24h"], 1)

    def test_the_number_of_queries_does_not_grow_with_analyzers_or_failures(self):
        client = APIClient()
        client.force_authenticate(self.cert)

        def queries():
            with CaptureQueriesContext(connection) as ctx:
                client.get(URL)
            return len(ctx)

        _job(self.case, self.vt, "Failure")
        first = queries()
        for n in range(5):
            extra = Analyzer.objects.create(name=f"extra{n}", analyzer_cortex_id=f"extra{n}")
            _job(self.case, extra, "Failure")
        self.assertEqual(queries(), first)

    def test_the_model_matches_its_migrations(self):
        from io import StringIO
        from django.core.management import call_command
        call_command("makemigrations", "cortex_job", "--check", "--dry-run", stdout=StringIO())

    def test_the_ledger_has_the_index_the_per_analyzer_scans_need(self):
        names = {tuple(i.fields) for i in CaseAnalyzerJob._meta.indexes}
        self.assertIn(("analyzer", "status", "created_at"), names)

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
