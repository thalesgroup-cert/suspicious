from django.contrib.auth.models import Group, User
from django.db import connection
from django.test import TestCase, override_settings
from django.test.utils import CaptureQueriesContext
from rest_framework.test import APIClient

from case_handler.models import Case, ObservableGroup, ObservableGroupArtifact
from cortex_job.models import Analyzer, AnalyzerReport
from ip_process.models import IP

BLOB = {"screenshot": "A" * 5000, "marker": "full-report-body"}


@override_settings(ROOT_URLCONF="suspicious.urls")
class SubmissionDetailReportFullTests(TestCase):
    def setUp(self):
        user = User.objects.create_user(username="soc", password="pw-12345")
        user.groups.add(Group.objects.get_or_create(name="CERT")[0])
        self.client = APIClient()
        self.client.force_authenticate(user)
        group = ObservableGroup.objects.create()
        ip = IP.objects.create(address="8.8.8.8", ioc_level="malicious", ioc_score=9, ioc_confidence=0.8)
        ObservableGroupArtifact.objects.create(group=group, artifact_type="IP", ip=ip)
        self.case = Case.objects.create(description="d", reporter=user, observable_group=group, results="Dangerous")
        a = Analyzer.objects.create(name="VirusTotal_GetReport_3_1", analyzer_cortex_id="vt", tier=1)
        for n in range(3):
            b = Analyzer.objects.create(name=f"A{n}", analyzer_cortex_id=f"a{n}", tier=1)
            AnalyzerReport.objects.create(
                cortex_job_id=f"j{n}", type="ip", status="Success", analyzer=b, ip=ip, level="malicious",
                confidence=90, score=10, report_summary={"s": n}, report_taxonomy={}, report_full=BLOB)
        AnalyzerReport.objects.create(
            cortex_job_id="j9", type="ip", status="Success", analyzer=a, ip=ip, level="malicious",
            confidence=90, score=10, report_summary={}, report_taxonomy={}, report_full=BLOB)

    def _get(self, query=""):
        with CaptureQueriesContext(connection) as ctx:
            r = self.client.get(f"/api/submissions/{self.case.id}/{query}")
        self.assertEqual(r.status_code, 200)
        return r, ctx

    def test_the_default_response_carries_no_report_full(self):
        r, _ = self._get()
        reports = r.json()["analyzer_reports"]
        self.assertEqual(len(reports), 4)
        for rep in reports:
            self.assertNotIn("report_full", rep)
        self.assertNotIn("full-report-body", r.content.decode())

    def test_the_default_request_never_reads_the_blob_from_the_database(self):
        _, ctx = self._get()
        self.assertEqual([q["sql"] for q in ctx.captured_queries if "report_full" in q["sql"]], [])

    def test_include_report_full_returns_it(self):
        r, _ = self._get("?include=report_full")
        for rep in r.json()["analyzer_reports"]:
            self.assertEqual(rep["report_full"], BLOB)

    def test_other_includes_are_ignored(self):
        r, _ = self._get("?include=something_else")
        self.assertNotIn("report_full", r.json()["analyzer_reports"][0])

    def test_the_summary_fields_are_unchanged(self):
        r, _ = self._get()
        rep = r.json()["analyzer_reports"][0]
        for key in ("id", "analyzer_name", "level", "score", "report_summary", "report_taxonomy", "target"):
            self.assertIn(key, rep)
