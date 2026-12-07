from unittest import mock

from case_handler.models import Case
from django.test import SimpleTestCase, TestCase

from connectors import engines
from connectors.base import CatalogEntry
from connectors.contrib.ai_model.mailtext import MailMaterial
from connectors.contrib.mail_signals import connector as mod
from connectors.contrib.mail_signals.connector import MAIL_SIGNALS, MailSignalsConnector

ENTRY = CatalogEntry(MAIL_SIGNALS, MAIL_SIGNALS, ("mail_archive",))
HEADERS = (
    "Received: from mx.corp.test by inbox.corp.test with ESMTPS; Mon, 01 Jun 2026 10:00:05 +0000\r\n"
    "Received: from relay.example by mx.corp.test with ESMTPSA; Mon, 01 Jun 2026 10:00:03 +0000\r\n"
    "Authentication-Results: mx.corp.test; spf=fail smtp.mailfrom=evil.test; dmarc=fail\r\n"
    "From: IT <it@evil.test>\r\nSubject: RE: password\r\nDate: Mon, 01 Jun 2026 10:00:00 +0000\r\n"
)


class ManifestTest(SimpleTestCase):
    def test_manifest_catalog_and_the_role(self):
        m = MailSignalsConnector.manifest
        self.assertEqual((m.name, m.provides, m.enabled_by_default), ("mail_signals", "analysis", False))
        c = MailSignalsConnector({})
        self.assertEqual([e.name for e in c.catalog(data_type="mail_archive")], [MAIL_SIGNALS])
        self.assertEqual(c.catalog(data_type="url"), [])
        self.assertEqual([e.name for e in c.catalog(name=MAIL_SIGNALS)], [MAIL_SIGNALS])
        self.assertEqual(c.catalog(data_type="mail_archive")[0].weight, 0.1)

    def test_the_engine_runs_it_next_to_the_ai_vote_on_a_mail_archive(self):
        roles = {"ai": "AI_Mail_Analyzer", "signals": MAIL_SIGNALS}
        kept = engines.select_analyzers("mail_archive", "5", [ENTRY], roles)
        self.assertEqual([e.name for e in kept], [MAIL_SIGNALS])
        self.assertEqual(engines.select_analyzers("mail_archive", "5", [CatalogEntry("Other", "Other", ("mail_archive",))], roles), [])
        with mock.patch("settings.config.get_section", return_value={"analyzers": {}}):
            self.assertEqual(engines._roles()["signals"], MAIL_SIGNALS)


class StartTest(TestCase):
    def _case(self):
        return Case.objects.create(description="", reporter=__import__("django.contrib.auth", fromlist=["x"]).get_user_model()
                                   .objects.create_user("r@x.test", "r@x.test", "pw"))

    def _start(self, case, material):
        with mock.patch.object(mod, "mail_archive_for", return_value=object()), \
                mock.patch.object(mod, "read_archive_material", return_value=material):
            return MailSignalsConnector({}).start(ENTRY, "mail_archive", str(case.pk))

    def test_a_mail_is_recorded_as_info_with_its_notes_and_never_votes(self):
        out = self._start(self._case(), MailMaterial(HEADERS, "body"))
        tax = out.finished.summary["taxonomies"][0]
        self.assertEqual((tax["level"], tax["predicate"]), ("info", "Notes"))
        full = out.finished.full["results"][0]
        self.assertEqual(full["mode"], "log")
        self.assertEqual(full["signals"]["received"]["hops"], 2)
        self.assertEqual(full["signals"]["authentication_results"][0]["authserv_id"], "mx.corp.test")
        self.assertTrue(any("SPF fail" in n for n in full["notes"]))
        self.assertEqual(tax["value"], str(len(full["notes"])))

    def test_no_archive_no_headers_a_bad_value_or_another_type_give_no_report(self):
        case = self._case()
        self.assertIsNone(self._start(case, None))
        self.assertIsNone(self._start(case, MailMaterial("  \n", "body")))
        self.assertIsNone(MailSignalsConnector({}).start(ENTRY, "mail_archive", "not-a-number"))
        self.assertIsNone(MailSignalsConnector({}).start(ENTRY, "url", "https://x.test"))
        with mock.patch.object(mod, "mail_archive_for", return_value=None):
            self.assertIsNone(MailSignalsConnector({}).start(ENTRY, "mail_archive", str(case.pk)))

    def test_a_store_outage_is_no_report_not_a_wrong_one(self):
        from connectors.providers import ProviderUnavailable

        with mock.patch.object(mod, "signals_for_case", side_effect=ProviderUnavailable("down", retryable=True)):
            self.assertIsNone(MailSignalsConnector({}).start(ENTRY, "mail_archive", "5"))


class ReportAnchorTest(TestCase):
    def test_a_mail_archive_report_hangs_on_the_mails_header(self):
        from types import SimpleNamespace

        from cortex_job.cortex_utils.cortex_and_job_management import CortexJob
        from cortex_job.models import AnalyzerReport

        header = object()
        case = SimpleNamespace(fileOrMail=SimpleNamespace(mail=SimpleNamespace(mail_header=header)))
        report = AnalyzerReport()
        with mock.patch.object(AnalyzerReport, "mail_header", None), mock.patch.object(AnalyzerReport, "save"):
            CortexJob.set_analyzer_report_data(report, case, "mail_archive")
            self.assertIs(report.mail_header, header)
        with self.assertRaises(ValueError):
            CortexJob.set_analyzer_report_data(
                AnalyzerReport(), SimpleNamespace(fileOrMail=SimpleNamespace(mail=None)), "mail_archive")


class TrustedServersFromTheSettingTest(TestCase):
    def test_the_setting_decides_which_results_are_trusted(self):
        for configured, expected in ((["mx.corp.test"], True), (["other.test"], False), (None, None)):
            with mock.patch.object(mod, "get_config", return_value=configured), \
                    mock.patch.object(mod, "mail_archive_for", return_value=object()), \
                    mock.patch.object(mod, "read_archive_material", return_value=MailMaterial(HEADERS, "body")), \
                    mock.patch.object(mod.Case.objects, "select_related") as qs:
                qs.return_value.filter.return_value.first.return_value = object()
                result = mod.signals_for_case(1)
            self.assertEqual(result["authentication_results"][0]["trusted"], expected, configured)
