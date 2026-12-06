"""A later report of the same analyzer on the same observable supersedes the earlier one in the verdict.

The living verdict relies on it: a re-analysis files a new report and the case is scored again, with no
change to the scoring code. These tests pin that through the live scoring path (score_replay).

"Later" is the later row: the weighted path reads the most recent report per analyzer with Max(id)
(CortexAnalyzerReports.get_analyzer_reports_by_type_and_artifact), and the display paths order by
creation date and then id. Reports are only ever appended, so the two agree."""
from datetime import timedelta

from django.test import TestCase

from case_handler.models import Result
from cortex_job.models import Analyzer, AnalyzerReport
from score_process import replay
from score_process.tests.test_score_replay import make_ioc_case


def later_report(case, level, job_id, minutes):
    """A report of the case's analyzer on its IP, created `minutes` after the first."""
    first = AnalyzerReport.objects.filter(ip=case.nonFileIocs.ip).order_by("pk").first()
    report = AnalyzerReport.objects.create(
        cortex_job_id=job_id, type="ip", status="Success", analyzer=first.analyzer, ip=first.ip,
        level=level, confidence=9, score=9 if level == "malicious" else 1,
        report_summary={"taxonomies": [{"level": level, "value": "x"}]}, report_taxonomy={}, report_full={})
    AnalyzerReport.objects.filter(pk=report.pk).update(creation_date=first.creation_date + timedelta(minutes=minutes))
    return report


class NewestReportWins(TestCase):
    def test_a_newer_dangerous_report_escalates_a_safe_case(self):
        case = make_ioc_case(41, stored=Result.SAFE, level="safe")
        self.assertEqual(replay.replay_case(case.pk).replay, Result.SAFE)
        later_report(case, "malicious", "rp41b", 60)
        self.assertEqual(replay.replay_case(case.pk).replay, Result.DANGEROUS)

    def test_a_newer_safe_report_replaces_an_older_dangerous_one(self):
        case = make_ioc_case(42, stored=Result.DANGEROUS, level="malicious")
        self.assertEqual(replay.replay_case(case.pk).replay, Result.DANGEROUS)
        later_report(case, "safe", "rp42b", 60)
        self.assertNotEqual(replay.replay_case(case.pk).replay, Result.DANGEROUS)

    def test_three_runs_in_a_row_the_last_one_decides(self):
        case = make_ioc_case(43, stored=Result.SAFE, level="safe")
        later_report(case, "malicious", "rp43b", 60)
        self.assertEqual(replay.replay_case(case.pk).replay, Result.DANGEROUS)
        later_report(case, "safe", "rp43c", 120)
        self.assertNotEqual(replay.replay_case(case.pk).replay, Result.DANGEROUS)

    def test_the_first_analysis_stays_readable(self):
        case = make_ioc_case(44, stored=Result.SAFE, level="safe")
        later_report(case, "malicious", "rp44b", 60)
        self.assertEqual(AnalyzerReport.objects.filter(ip=case.nonFileIocs.ip).count(), 2)
        self.assertEqual(Analyzer.objects.filter(name="ReplayAbuse").count(), 1)
