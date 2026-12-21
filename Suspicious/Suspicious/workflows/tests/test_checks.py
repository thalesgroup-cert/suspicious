from unittest import mock

from django.test import TestCase

from cortex_job.models import Analyzer, AnalyzerReport
from url_process.models import URL
from workflows.checks import CHECKS, DONE, FAILED, NO_DATA, NOTHING, SKIPPED, CheckResult, declared_outputs, way_out
from connectors.models import ConnectorState
from workflows.material import Item, Material, from_bytes, parse

from . import mails


def run(raw, key):
    with mails.ours():
        return CHECKS[key].run(from_bytes(raw))


class StatusTests(TestCase):
    def test_found_nothing_is_done_not_no_data(self):
        with mails.ours():
            material = from_bytes(mails.plain())
            results = {key: check.run(material) for key, check in CHECKS.items() if not check.takes_block}
        for key in ("base.headers", "base.conversation"):
            self.assertEqual([r.status for r in results[key]], [DONE], key)
            self.assertEqual(results[key][0].outputs["points"], 0, key)
        self.assertEqual([r.status for r in results["base.attachments"]], [NOTHING])
        self.assertEqual({r.status for r in results["base.links"]}, {DONE})
        self.assertEqual(results["connector.reputation"][0].status, SKIPPED)
        self.assertEqual(results["connector.reputation"][0].detail, "no stored reports for a mail file")

    def test_way_out(self):
        r = CheckResult
        self.assertEqual(way_out([r(FAILED), r(DONE)]), "done")
        self.assertEqual(way_out([r(NO_DATA), r(FAILED)]), "failed")
        for nothing in ([], [r(NOTHING)], [r(NO_DATA)], [r(SKIPPED)]):
            self.assertEqual(way_out(nothing), "no_data")

    def test_each_check_has_a_one_line_description(self):
        for key, check in CHECKS.items():
            self.assertTrue(check.description.strip(), key)
            self.assertNotIn("\n", check.description, key)
            self.assertLessEqual(len(check.description), 110, key)

    def test_each_check_declares_its_outputs(self):
        self.assertEqual(declared_outputs()["base.domains"], {"points": "int", "lookalike": "bool"})
        self.assertEqual(set(declared_outputs()), set(CHECKS))

    def test_a_check_that_raises_fails_with_the_class_name_only(self):
        with mails.ours(), mock.patch("workflows.checks.collect_signals", side_effect=ValueError("secret mail text")):
            results = CHECKS["base.headers"].run(from_bytes(mails.plain()))
        self.assertEqual([(r.status, r.detail) for r in results], [(FAILED, "ValueError")])


class ConversationTests(TestCase):
    def test_no_company_directory_is_asked(self):
        ConnectorState.objects.create(name="mail_consistency", enabled=True)
        material = Material(msg=parse(mails.plain())[0], error="", items=[], left_out={}, deny_reason="", sender_proven=False,
                            case=object())
        with mails.ours(), mock.patch("connectors.contrib.mail_consistency.connector.build_directory",
                                      side_effect=AssertionError("directory asked")):
            results = CHECKS["base.conversation"].run(material)
        self.assertEqual([r.status for r in results], [DONE])


class FindingTests(TestCase):
    def test_a_mail_with_no_from_has_no_sender_domain(self):
        sender = [r for r in run(mails.no_from(), "base.domains") if r.item is None]
        self.assertEqual([(r.status, r.detail) for r in sender], [(NO_DATA, "no From")])

    def test_an_executable_attachment(self):
        results = run(mails.executable_attachment(), "base.attachments")
        self.assertEqual(results[0].status, DONE)
        self.assertEqual((results[0].item.type, results[0].item.label), ("attachment", "attachment 1"))  # not its name
        self.assertTrue(results[0].outputs["executable"])
        self.assertEqual(results[0].facts[0].key, "double_extension")

    def test_a_forged_thread(self):
        results = run(mails.forged_thread(), "base.conversation")
        self.assertIn("fake_history", [f.key for f in results[0].facts])
        self.assertGreater(results[0].outputs["points"], 0)
        self.assertIn("fake_thread", [f.key for f in run(mails.forged_thread(), "base.headers")[0].facts])

    def test_two_from_headers(self):
        self.assertIn("many_from", [f.key for f in run(mails.two_from(), "base.headers")[0].facts])

    def test_each_broken_mail_still_gets_answers(self):
        for build in (mails.no_from, mails.two_from, mails.bad_charset, mails.truncated_mime):
            with self.subTest(build.__name__), mails.ours():
                material = from_bytes(build())
                statuses = [r.status for check in CHECKS.values() if not check.takes_block for r in check.run(material)]
                self.assertIn(DONE, statuses)

    def test_no_result_carries_mail_text(self):
        secret = "Hello Sam,\nthe invoice is at"
        with mails.ours():
            material = from_bytes(mails.forged_thread())
            for check in (c for c in CHECKS.values() if not c.takes_block):
                for r in check.run(material):
                    self.assertNotIn(secret, repr(r))
                    self.assertTrue(all(len(f.note) <= 120 for f in r.facts))


class ReputationTests(TestCase):
    def setUp(self):
        self.url = URL.objects.create(address="https://evil.example/login")
        for name, level in (("VirusTotal_GetReport", "malicious"), ("Suspicious_URL_Evidence", "suspicious")):
            analyzer = Analyzer.objects.create(name=name, analyzer_cortex_id=name, tier=1)
            AnalyzerReport.objects.create(cortex_job_id=name, type="url", status="Success", analyzer=analyzer, url=self.url,
                                          level=level, confidence=100, score=9, report_summary={}, report_taxonomy={},
                                          report_full={})

    def material(self, items):
        return Material(msg=None, error="", items=items, left_out={}, deny_reason="", sender_proven=False, case=object())

    def reputation(self, items, targets):
        with mock.patch("workflows.material.collect_case_targets", return_value=targets):
            return CHECKS["connector.reputation"].run(self.material(items))

    def test_reputation_reads_reports_and_starts_nothing(self):
        with mock.patch("connectors.engines.dispatch", side_effect=AssertionError("started")), \
                mock.patch("requests.Session.send", side_effect=AssertionError("called out")):
            results = self.reputation([Item("link", self.url.address, self.url)], [(self.url, "url")])
        self.assertEqual([r.status for r in results], [DONE])
        self.assertEqual(results[0].outputs, {"worst": "Dangerous", "sources": 1})  # the base check's own report is left out
        self.assertEqual([s.name for s in results[0].sources], ["VirusTotal_GetReport"])

    def test_no_report_is_no_data_and_no_item_is_nothing(self):
        other = URL.objects.create(address="https://quiet.example/")
        self.assertEqual([r.status for r in self.reputation([], [(other, "url")])], [NO_DATA])
        self.assertEqual([r.status for r in self.reputation([], [])], [NOTHING])

    def test_a_flagged_link_past_the_cap_is_read(self):
        quiet = [URL.objects.create(address=f"https://quiet{n}.example/") for n in range(25)]
        kept = [Item("link", u.address, u) for u in quiet[:20]]
        results = self.reputation(kept, [(u, "url") for u in quiet] + [(self.url, "url")])
        done = [r for r in results if r.status == DONE]
        self.assertEqual([(r.item.label, r.outputs["worst"]) for r in done], [(self.url.address, "Dangerous")])
        self.assertEqual(len(results), 26)

    def test_every_source_failed_is_failed(self):
        AnalyzerReport.objects.update(status="Failure")
        results = self.reputation([], [(self.url, "url")])
        self.assertEqual([r.status for r in results], [FAILED])
