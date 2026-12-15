"""engines._start reuses a recent Success report of the same analyzer on the same IOC row (analysis.reuse_hours)."""
from datetime import timedelta
from unittest import mock

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils import timezone

from case_handler.models import Case, CaseHasNonFileIocs
from common.http_client import BREAKERS
from connectors import engines
from connectors.contrib.fixture.connector import FixtureEngineConnector
from connectors.models import ConnectorState
from connectors.registry import ConnectorRegistry
from connectors.tests.test_engines_dispatch import CONFIGS, e, make_engine
from connectors.tests.test_fixture_pipeline import FixturePipelineTest
from cortex_job.models import AnalyzerReport, CaseAnalyzerJob
from hash_process.models import Hash
from ip_process.models import IP
from url_process.models import URL

ON = {"url": 24, "domain": 24, "ip": 24, "hash": 168}


def reuse(cfg):
    return mock.patch("connectors.engines.get_config", return_value=cfg)


class EngineReuseTest(TestCase):
    def setUp(self):
        patcher = mock.patch.dict(BREAKERS)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.fake = make_engine("fake_a")
        self.fake.offered, self.fake.started = [e("VT")], []
        self.fake.reusable_results = True
        registry = ConnectorRegistry()
        registry.register(self.fake)
        for target in ("connectors.engines.registry", "connectors.delivery.registry",
                       "connectors.dispatch.registry"):
            patcher = mock.patch(target, registry)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = mock.patch("settings.config.get_section", side_effect=lambda n: CONFIGS.get(n, {}))
        patcher.start()
        self.addCleanup(patcher.stop)
        ConnectorState.objects.create(name="fake_a", enabled=True)
        user = get_user_model().objects.create_user(username="reuse", password="x")
        self.case = Case.objects.create(status="On Going", description="", reporter=user)
        self.case2 = Case.objects.create(status="On Going", description="", reporter=user)
        self.url = URL.objects.create(address="http://phish.example/login")

    def first_run(self, value=None, data_type="url", status="Success", age=timedelta(hours=1)):
        """A finished (or not) job of the first case; returns its report."""
        AnalyzerReport.objects.all().delete()
        CaseAnalyzerJob.objects.all().delete()
        engines.dispatch(value or self.url, data_type, self.case)
        reports = AnalyzerReport.objects.filter(**{data_type: value or self.url})
        reports.update(status=status, creation_date=timezone.now() - age,
                       last_update=timezone.now() - age, report_full={"done": 1})
        CaseAnalyzerJob.objects.update(status=status)
        self.fake.started.clear()
        return reports.first()

    def test_off_by_default_starts_the_job(self):
        self.first_run()
        with reuse(None):
            self.assertEqual(engines.dispatch(self.url, "url", self.case2), ["fake_a-job-VT"])
        self.assertEqual(len(self.fake.started), 1)
        self.assertEqual(AnalyzerReport.objects.count(), 2)

    def test_anything_but_a_positive_whole_number_is_off(self):
        self.first_run()
        for bad in (0, -5, "24", 2.5, True, None, [24], {"url": 0}, {"url": -1}, {"url": "x"}, {"url": True},
                    {"url": 1.5}, {"ip": 24}):
            with self.subTest(bad=bad), reuse(bad):
                engines.dispatch(self.url, "url", self.case2)
                self.assertEqual(len(self.fake.started), 1, bad)
            CaseAnalyzerJob.objects.filter(case=self.case2).delete()
            self.fake.started.clear()

    def test_a_fresh_success_is_reused_and_the_engine_is_not_called(self):
        report = self.first_run()
        with reuse(ON):
            ids = engines.dispatch(self.url, "url", self.case2)
        self.assertEqual(ids, ["fake_a-job-VT"])
        self.assertEqual(self.fake.started, [])
        self.assertEqual(AnalyzerReport.objects.count(), 1)
        row = CaseAnalyzerJob.objects.get(case=self.case2)
        self.assertEqual((row.analyzer_report_id, row.cortex_job_id, row.status, row.analyzer_id),
                         (report.id, report.cortex_job_id, "Success", report.analyzer_id))
        self.assertIsNotNone(row.completed_at)

    def test_old_failed_and_unfinished_reports_are_not_reused(self):
        for status, age in (("Success", timedelta(hours=25)), ("Failure", timedelta(hours=1)),
                            ("InProgress", timedelta(hours=1)), ("Waiting", timedelta(hours=1)),
                            ("Deleted", timedelta(hours=1))):
            with self.subTest(status=status, age=age):
                self.first_run(status=status, age=age)
                with reuse(ON):
                    engines.dispatch(self.url, "url", self.case2)
                self.assertEqual(len(self.fake.started), 1)
                self.assertEqual(AnalyzerReport.objects.count(), 2)
                CaseAnalyzerJob.objects.filter(case=self.case2).delete()
                self.fake.started.clear()

    def test_age_counts_from_the_report_creation_not_its_last_update(self):
        self.first_run(age=timedelta(hours=25))
        AnalyzerReport.objects.update(last_update=timezone.now() - timedelta(hours=2))
        with reuse(ON):
            engines.dispatch(self.url, "url", self.case2)
        self.assertEqual(len(self.fake.started), 1)

    def test_a_report_saved_a_moment_ago_is_not_reused(self):
        self.first_run()
        AnalyzerReport.objects.update(last_update=timezone.now() - timedelta(seconds=10))
        with reuse(ON):
            engines.dispatch(self.url, "url", self.case2)
        self.assertEqual(len(self.fake.started), 1)

    def test_a_placeholder_body_is_not_reused(self):
        self.first_run()
        AnalyzerReport.objects.update(report_full={"ongoing": "analysis"})
        with reuse(ON):
            engines.dispatch(self.url, "url", self.case2)
        self.assertEqual(len(self.fake.started), 1)

    def test_an_engine_that_did_not_opt_in_never_reuses(self):
        self.first_run()
        self.fake.reusable_results = False
        with reuse(ON):
            engines.dispatch(self.url, "url", self.case2)
        self.assertEqual(len(self.fake.started), 1)

    def test_only_the_cortex_connector_opts_in(self):
        from connectors.base import Connector
        from connectors.contrib.cortex.connector import CortexConnector
        self.assertTrue(CortexConnector.reusable_results)
        self.assertFalse(Connector.reusable_results)

    def test_a_failing_lookup_runs_the_analyzer(self):
        from django.db import DatabaseError
        self.first_run()
        with reuse(ON), mock.patch("cortex_job.models.AnalyzerReport.objects") as objs, \
                self.assertLogs("connectors.engines", "WARNING") as logs:
            objs.filter.side_effect = DatabaseError("secret detail")
            engines.dispatch(self.url, "url", self.case2)
        self.assertEqual(len(self.fake.started), 1)
        self.assertIn("DatabaseError", logs.output[0])
        self.assertNotIn("secret", logs.output[0])

    def test_force_always_runs(self):
        self.first_run()
        with reuse(ON):
            engines.dispatch(self.url, "url", self.case2, force=True)
        self.assertEqual(len(self.fake.started), 1)

    def test_another_analyzer_or_value_is_not_reused(self):
        self.first_run()
        self.fake.offered = [e("Other")]
        with reuse(ON):
            engines.dispatch(self.url, "url", self.case2)
            engines.dispatch(URL.objects.create(address="http://other.example/"), "url", self.case2)
        self.assertEqual([n for n, *_ in self.fake.started], ["Other", "Other"])

    def test_the_window_is_per_type(self):
        ip = IP.objects.create(address="203.0.113.7")
        self.fake.offered = [e("IPCheck", "ip")]
        self.first_run(ip, "ip", age=timedelta(hours=30))
        with reuse({"url": 24, "ip": 48}):
            engines.dispatch(ip, "ip", self.case2)
        self.assertEqual(self.fake.started, [])
        hash_ = Hash.objects.create(value="a" * 64)
        self.fake.offered = [e("HashCheck", "hash")]
        self.first_run(hash_, "hash", age=timedelta(hours=30))
        with reuse({"hash": 24}):
            engines.dispatch(hash_, "hash", self.case2)
        self.assertEqual(len(self.fake.started), 1)

    def test_a_file_is_never_reused(self):
        header_like = mock.Mock()
        with reuse({"file": 24, "mail_body": 24, "mail_header": 24, "mail_archive": 24}), \
                mock.patch("cortex_job.models.AnalyzerReport.objects") as lookup:
            for data_type in ("file", "mail_body", "mail_header", "mail_archive", "mail"):
                self.assertIsNone(engines._reuse(self.fake, header_like, "fake_a", e("VT"), data_type, self.case))
            lookup.assert_not_called()

    def test_the_same_case_dispatching_twice_keeps_one_row(self):
        self.first_run()
        with reuse(ON):
            engines.dispatch(self.url, "url", self.case2)
            self.assertEqual(engines.dispatch(self.url, "url", self.case2), ["fake_a-job-VT"])
        self.assertEqual(CaseAnalyzerJob.objects.filter(case=self.case2).count(), 1)
        self.assertEqual(self.fake.started, [])

    def test_the_same_case_reusing_its_own_job_keeps_one_row(self):
        self.first_run()
        with reuse(ON):
            engines.dispatch(self.url, "url", self.case)
        self.assertEqual(CaseAnalyzerJob.objects.filter(case=self.case).count(), 1)

    def test_mixed_some_reused_some_started(self):
        self.fake.offered = [e("VT"), e("Other")]
        self.first_run()  # both analyzers ran for case 1
        AnalyzerReport.objects.filter(analyzer__name="Other").update(status="Failure")
        with reuse(ON):
            ids = engines.dispatch(self.url, "url", self.case2)
        self.assertEqual(sorted(ids), ["fake_a-job-Other", "fake_a-job-VT"])
        self.assertEqual([n for n, *_ in self.fake.started], ["Other"])
        self.assertEqual(CaseAnalyzerJob.objects.filter(case=self.case2).count(), 2)
        self.assertEqual(AnalyzerReport.objects.filter(analyzer__name="VT").count(), 1)
        self.assertEqual(AnalyzerReport.objects.filter(analyzer__name="Other").count(), 2)


class ReuseVerdictTest(FixturePipelineTest):
    """The fixture engine finishes at start, so the whole pipeline runs for real."""

    def test_a_reused_job_gives_the_same_verdict(self):
        url = URL.objects.create(address="http://evil.example/login")  # one row, as get_or_create shares it
        verdicts = []
        patcher = mock.patch.object(FixtureEngineConnector, "reusable_results", True, create=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        for reused in (False, True):
            case = self._case()
            case.nonFileIocs = CaseHasNonFileIocs.objects.create(case=case, url=url)
            case.save(update_fields=["nonFileIocs"])
            with reuse(ON if reused else None):
                self.dispatch(case)
            verdicts.append(self.reconcile(case))
            AnalyzerReport.objects.update(last_update=timezone.now() - timedelta(minutes=5))
        fresh, shared = verdicts
        self.assertEqual(AnalyzerReport.objects.count(), 1)
        self.assertEqual(CaseAnalyzerJob.objects.values("cortex_job_id").distinct().count(), 1)
        self.assertEqual(CaseAnalyzerJob.objects.count(), 2)
        self.assertEqual(shared.results, "Dangerous")
        self.assertEqual((shared.results, shared.final_score, shared.final_confidence, shared.description),
                         (fresh.results, fresh.final_score, fresh.final_confidence, fresh.description))
