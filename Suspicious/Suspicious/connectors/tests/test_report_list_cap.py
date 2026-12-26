from django.test import SimpleTestCase

from connectors.engines import REPORT_LIST_CAP, apply_result
from connectors.base import FETCH_RESULT, FetchResult
from cortex_job.models import Analyzer, AnalyzerReport


def _apply(analyzer, full, stored=None):
    report = AnalyzerReport(status="InProgress", report_summary={}, report_full=stored or {}, report_taxonomy={},
                            analyzer=Analyzer(name=analyzer))
    return report, apply_result(report, FetchResult(state=FETCH_RESULT, status="Success", summary=None, full=full))


class ReportListCapTests(SimpleTestCase):
    def test_the_two_long_lists_keep_their_first_entries_and_the_count(self):
        many = list(range(REPORT_LIST_CAP + 40))
        for analyzer, outer, key in (("Crt_sh_Transparency_Logs_1_0", "certobj", "result"),
                                     ("Mnemonic_pDNS_Public_3_0", "findings", "data")):
            with self.subTest(analyzer):
                sent = {outer: {key: many, "other": "kept"}, "ongoing": ""}
                report, changed = _apply(analyzer, sent)
                self.assertEqual(report.report_full[outer],
                                 {key: many[:REPORT_LIST_CAP], f"{key}_cut_from": len(many), "other": "kept"})
                self.assertIn("report_full", changed)
                self.assertEqual(len(sent[outer][key]), len(many))  # the engine's own object is left alone

    def test_the_same_answer_read_again_changes_nothing(self):
        sent = {"certobj": {"result": list(range(REPORT_LIST_CAP + 1))}}
        first, _ = _apply("Crt_sh_Transparency_Logs_1_0", sent)
        self.assertNotIn("report_full", _apply("Crt_sh_Transparency_Logs_1_0", sent, first.report_full)[1])

    def test_short_lists_other_analyzers_and_odd_shapes_are_left_as_sent(self):
        many = list(range(REPORT_LIST_CAP + 1))
        for analyzer, full in (("Crt_sh_Transparency_Logs_1_0", {"certobj": {"result": many[:REPORT_LIST_CAP]}}),
                               ("VirusTotal_GetReport_3_1", {"certobj": {"result": many}}),
                               ("Crt_sh_Transparency_Logs_1_0", {"certobj": None, "errorMessage": "x"}),
                               ("Mnemonic_pDNS_Public_3_0", {"findings": {"data": "not a list"}})):
            with self.subTest(analyzer=analyzer, full=str(full)[:40]):
                self.assertEqual(_apply(analyzer, full)[0].report_full, full)
