"""A report that failed (or is still running) never replaces an older successful one of the same analyzer on the
same observable. The living verdict re-analyses finalised cases: an analyzer that times out on the second look must
not erase what it found on the first, in the verdict or on the screen."""
from django.contrib.auth import get_user_model
from django.test import TestCase

from api.views.investigations import _dedup_analyzer_reports
from case_handler.models import Case, ObservableGroup, ObservableGroupArtifact, Result
from cortex_job.models import Analyzer, AnalyzerReport
from ip_process.models import IP
from score_process import replay
from score_process.scoring.apply import finalise_ioc_group
from score_process.scoring.cortex_analyzers.reports import CortexAnalyzerReports
from score_process.tests.test_score_replay import make_ioc_case
from url_process.models import URL


def later(case, status, job_id):
    first = AnalyzerReport.objects.filter(ip=case.nonFileIocs.ip).order_by("pk").first()
    return AnalyzerReport.objects.create(
        cortex_job_id=job_id, type="ip", status=status, analyzer=first.analyzer, ip=first.ip,
        level="info", confidence=0, score=0, report_summary={"ongoing": "analysis"}, report_taxonomy={}, report_full={})


class WeightedPathTests(TestCase):
    def test_a_newer_failure_keeps_the_dangerous_finding(self):
        case = make_ioc_case(61, stored=Result.DANGEROUS, level="malicious")
        later(case, "Failure", "f61")
        self.assertEqual(replay.replay_case(case.pk).replay, Result.DANGEROUS)

    def test_a_newer_report_still_running_keeps_it_too(self):
        case = make_ioc_case(62, stored=Result.DANGEROUS, level="malicious")
        later(case, "InProgress", "p62")
        self.assertEqual(replay.replay_case(case.pk).replay, Result.DANGEROUS)

    def test_a_newer_failure_keeps_a_safe_finding_safe(self):
        case = make_ioc_case(63, stored=Result.SAFE, level="safe")
        later(case, "Failure", "f63")
        self.assertEqual(replay.replay_case(case.pk).replay, Result.SAFE)

    def test_the_query_returns_the_success_not_the_failure(self):
        case = make_ioc_case(64, stored=Result.DANGEROUS, level="malicious")
        failed = later(case, "Failure", "f64")
        rows = CortexAnalyzerReports.get_analyzer_reports_by_type_and_artifact("ip", case.nonFileIocs.ip)
        self.assertEqual([r.status for r in rows], ["Success"])
        self.assertNotIn(failed.pk, [r.pk for r in rows])

    def test_a_newer_success_after_a_failure_decides(self):
        case = make_ioc_case(65, stored=Result.DANGEROUS, level="malicious")
        later(case, "Failure", "f65")
        newest = later(case, "Success", "s65")
        AnalyzerReport.objects.filter(pk=newest.pk).update(
            level="safe", score=1, confidence=9, report_summary={"taxonomies": [{"level": "safe", "value": "x"}]})
        rows = CortexAnalyzerReports.get_analyzer_reports_by_type_and_artifact("ip", case.nonFileIocs.ip)
        self.assertEqual([r.pk for r in rows], [newest.pk])

    def test_an_analyzer_that_only_ever_failed_is_still_seen_as_failed(self):
        user = get_user_model().objects.get_or_create(username="replay_u")[0]
        ip = IP.objects.create(address="203.0.113.66")
        analyzer = Analyzer.objects.create(name="OnlyFails", analyzer_cortex_id="OnlyFails", weight=1)
        failed = AnalyzerReport.objects.create(
            cortex_job_id="of", type="ip", status="Failure", analyzer=analyzer, ip=ip, level="info", confidence=0,
            score=0, report_summary={}, report_taxonomy={}, report_full={})
        rows = CortexAnalyzerReports.get_analyzer_reports_by_type_and_artifact("ip", ip)
        self.assertEqual([r.pk for r in rows], [failed.pk])
        self.assertIsNotNone(user)


class DisplayAndCategoricalPathTests(TestCase):
    def test_the_report_shown_for_an_analyzer_is_the_success(self):
        case = make_ioc_case(67, stored=Result.DANGEROUS, level="malicious")
        failed = later(case, "Failure", "f67")
        from api.utils.analyzer_reports import reports_for_case

        shown = _dedup_analyzer_reports(reports_for_case(case))
        self.assertEqual([r.status for r in shown], ["Success"])
        self.assertNotIn(failed.pk, [r.pk for r in shown])

    def test_the_ioc_group_verdict_keeps_a_finding_when_the_second_look_fails(self):
        user = get_user_model().objects.get_or_create(username="grp_u")[0]
        group = ObservableGroup.objects.create(label="g")
        url = URL.objects.create(address="http://evil.example/login")
        ObservableGroupArtifact.objects.create(group=group, artifact_type="URL", url=url)
        case = Case.objects.create(observable_group=group, reporter=user, description="")
        vt = Analyzer.objects.create(name="VirusTotal_GetReport_3_1", analyzer_cortex_id="VirusTotal_GetReport_3_1", tier=1)
        AnalyzerReport.objects.create(
            cortex_job_id="g1", type="url", status="Success", analyzer=vt, url=url, level="malicious", confidence=90,
            score=9, report_summary={"taxonomies": [{"level": "malicious"}]}, report_taxonomy={}, report_full={})
        AnalyzerReport.objects.create(
            cortex_job_id="g2", type="url", status="Failure", analyzer=vt, url=url, level="info", confidence=0,
            score=0, report_summary={}, report_taxonomy={}, report_full={})
        finalise_ioc_group(case)
        case.refresh_from_db()
        self.assertEqual(case.results, Result.DANGEROUS)
