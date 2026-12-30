from unittest import mock

from django.contrib.auth.models import Group, User
from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from case_handler.models import Case, ObservableGroup, ObservableGroupArtifact
from connectors.models import ConnectorState
from cortex_job.models import Analyzer, AnalyzerReport
from ip_process.models import IP
from url_process.models import URL


def _make_user(username, *, investigator):
    u = User.objects.create_user(username=username, password="pw-12345")
    if investigator:
        g, _ = Group.objects.get_or_create(name="CERT")
        u.groups.add(g)
    return u


@override_settings(ROOT_URLCONF="suspicious.urls")
class SubmissionTicketTests(TestCase):
    def setUp(self):
        self.user = _make_user("soc", investigator=True)
        self.client = APIClient()
        self.client.force_authenticate(self.user)

        group = ObservableGroup.objects.create()
        self.ip = IP.objects.create(address="8.8.8.8", ioc_level="malicious",
                                    ioc_score=9, ioc_confidence=0.8)
        self.url = URL.objects.create(address="https://evil.example/login")
        ObservableGroupArtifact.objects.create(group=group, artifact_type="IP", ip=self.ip)
        ObservableGroupArtifact.objects.create(group=group, artifact_type="URL", url=self.url)
        self.case = Case.objects.create(
            description="d", reporter=self.user, observable_group=group,
            results="Dangerous", final_score=92.0, final_confidence=0.8,
            category_ai="Phishing",
            verdict_rationale=["VirusTotal flagged 8.8.8.8 as malicious."],
        )
        a = Analyzer.objects.create(name="VirusTotal_GetReport_3_1",
                                    analyzer_cortex_id="vt", tier=1)
        AnalyzerReport.objects.create(
            cortex_job_id="j1", type="ip", status="Success", analyzer=a, ip=self.ip,
            level="malicious", confidence=90, score=10,
            report_summary={}, report_taxonomy={}, report_full={},
        )

    def _url(self):
        return f"/api/submissions/{self.case.id}/ticket/"

    def test_ticket_payload_shape(self):
        r = self.client.get(self._url())
        self.assertEqual(r.status_code, 200)
        body = r.json()

        self.assertEqual(body["case_id"], self.case.id)
        self.assertEqual(body["verdict"]["result"], "Dangerous")
        self.assertEqual(body["verdict"]["severity"], 4)
        self.assertEqual(body["verdict"]["ai_classification"], "Phishing")
        self.assertIn("VirusTotal flagged", body["verdict"]["rationale"][0])
        self.assertTrue(body["recommended_action"])

        obs = {o["data"]: o for o in body["observables"]}
        self.assertEqual(obs["8.8.8.8"]["dataType"], "ip")
        self.assertEqual(obs["8.8.8.8"]["verdict"], "malicious")
        self.assertEqual(obs["https://evil.example/login"]["verdict"], "inconclusive")

        summary = body["analyzer_summary"]
        self.assertEqual(summary["total_reports"], 1)
        self.assertEqual(summary["by_verdict"].get("malicious"), 1)
        self.assertIn("VirusTotal_GetReport_3_1", summary["analyzers"])

    def test_requires_investigator(self):
        self.client.force_authenticate(_make_user("reporter", investigator=False))
        self.assertEqual(self.client.get(self._url()).status_code, 403)

    def test_requires_auth(self):
        self.client.force_authenticate(None)
        self.assertIn(self.client.get(self._url()).status_code, (401, 403))

    def test_unknown_case_404(self):
        self.assertEqual(self.client.get("/api/submissions/999999/ticket/").status_code, 404)


@override_settings(ROOT_URLCONF="suspicious.urls")
class SubmissionTicketPushTests(TestCase):
    def setUp(self):
        self.user = _make_user("soc2", investigator=True)
        self.client = APIClient()
        self.client.force_authenticate(self.user)
        group = ObservableGroup.objects.create()
        ObservableGroupArtifact.objects.create(
            group=group, artifact_type="IP",
            ip=IP.objects.create(address="1.2.3.4", ioc_level="suspicious"),
        )
        self.case = Case.objects.create(
            description="d", reporter=self.user, observable_group=group,
            results="Suspicious", final_score=60.0, final_confidence=0.5,
        )
        ConnectorState.objects.update_or_create(name="thehive", defaults={"enabled": True})

    def _url(self):
        return f"/api/submissions/{self.case.id}/ticket/"

    def _cfg(self, **over):
        base = {"url": "https://hive", "api_key": "k"}
        base.update(over)
        return base

    def test_push_disabled_connector_409(self):
        ConnectorState.objects.update_or_create(name="thehive", defaults={"enabled": False})
        self.assertEqual(self.client.post(self._url()).status_code, 409)

    def test_push_unconfigured_409(self):
        with mock.patch("connectors.registry.registry.instantiate") as inst:
            inst.return_value.config = {"url": "", "api_key": ""}
            self.assertEqual(self.client.post(self._url()).status_code, 409)

    def test_push_creates_alert_and_records_id(self):
        with mock.patch("connectors.registry.registry.instantiate") as inst, \
             mock.patch("connectors.contrib.thehive.phishing.create_new_alert",
                        return_value={"_id": "~999"}) as cna, \
             mock.patch("connectors.contrib.thehive.phishing.add_observables_to_item") as add:
            inst.return_value.config = self._cfg()
            r = self.client.post(self._url())
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["status"], "created")
        self.assertEqual(r.json()["alert_id"], "~999")
        self.case.refresh_from_db()
        self.assertEqual(self.case.thehive_alert_id, "~999")
        cna.assert_called_once()
        add.assert_called_once()

    def test_push_updates_existing_alert(self):
        self.case.thehive_alert_id = "~abc"
        self.case.save(update_fields=["thehive_alert_id"])
        with mock.patch("connectors.registry.registry.instantiate") as inst, \
             mock.patch("connectors.contrib.thehive.phishing.update_alert") as upd, \
             mock.patch("connectors.contrib.thehive.phishing.add_observables_to_item"), \
             mock.patch("connectors.contrib.thehive.phishing.create_new_alert") as cna:
            inst.return_value.config = self._cfg()
            r = self.client.post(self._url())
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["status"], "updated")
        self.assertEqual(r.json()["alert_id"], "~abc")
        upd.assert_called_once()
        cna.assert_not_called()

    def test_push_stamps_the_pusher_on_the_alert(self):
        with mock.patch("connectors.registry.registry.instantiate") as inst, \
             mock.patch("connectors.contrib.thehive.phishing.create_new_alert",
                        return_value={"_id": "~999"}) as cna, \
             mock.patch("connectors.contrib.thehive.phishing.add_observables_to_item"):
            inst.return_value.config = self._cfg()
            self.client.post(self._url())
        description, tags = cna.call_args.args[2], cna.call_args.args[9]
        self.assertIn(f"**Pushed by:** {self.user.username}", description)
        self.assertIn(f"suspicious:pushed-by:{self.user.username}", tags)

    def test_push_writes_an_audit_line(self):
        with mock.patch("connectors.registry.registry.instantiate") as inst, \
             mock.patch("connectors.contrib.thehive.phishing.create_new_alert",
                        return_value={"_id": "~999"}), \
             mock.patch("connectors.contrib.thehive.phishing.add_observables_to_item"), \
             self.assertLogs("audit.thehive_push", "INFO") as logs:
            inst.return_value.config = self._cfg()
            self.client.post(self._url(), REMOTE_ADDR="10.1.2.3")
        rec = logs.records[0]
        self.assertEqual(rec.getMessage(), "THEHIVE_PUSH")
        self.assertEqual(
            (rec.username, rec.case_id, rec.alert_id, rec.outcome, rec.ip_address),
            (self.user.username, self.case.id, "~999", "created", "10.1.2.3"),
        )

    def test_failed_push_is_audited_too(self):
        from connectors.contrib.thehive.phishing import TheHivePushError

        self.case.thehive_alert_id = "~abc"
        self.case.save(update_fields=["thehive_alert_id"])
        with mock.patch("connectors.registry.registry.instantiate") as inst, \
             mock.patch("connectors.contrib.thehive.phishing.update_alert",
                        side_effect=TheHivePushError("boom http://thehive.internal:9000")), \
             self.assertLogs("audit.thehive_push", "INFO") as logs:
            inst.return_value.config = self._cfg()
            r = self.client.post(self._url())
        self.assertEqual(r.status_code, 502)
        self.assertEqual(r.json()["detail"], "TheHive push failed.")
        rec = logs.records[0]
        self.assertEqual((rec.username, rec.outcome, rec.alert_id), (self.user.username, "failed", "~abc"))
        self.assertIn("boom", rec.error)

    def test_an_unexpected_error_is_audited_without_its_text(self):
        with mock.patch("connectors.registry.registry.instantiate") as inst, \
             mock.patch("connectors.contrib.thehive.phishing.create_new_alert",
                        return_value={"_id": "~999"}), \
             mock.patch("connectors.contrib.thehive.phishing.add_observables_to_item",
                        side_effect=KeyError("secret-key-name")), \
             self.assertLogs("audit.thehive_push", "INFO") as logs:
            inst.return_value.config = self._cfg()
            r = self.client.post(self._url())
        self.assertEqual(r.status_code, 502)
        self.assertEqual(r.json()["detail"], "TheHive push failed.")
        rec = logs.records[0]
        self.assertEqual((rec.username, rec.outcome), (self.user.username, "failed"))
        self.assertEqual(rec.error, "KeyError")
        self.assertNotIn("secret-key-name", rec.error)

    def test_ticket_and_alert_description_carry_classification_and_failed_analyzers(self):
        from cortex_job.models import Analyzer as A, AnalyzerReport as R
        a, _ = A.objects.get_or_create(name="Shodan", defaults={"analyzer_cortex_id": "sh1", "tier": 2})
        R.objects.create(cortex_job_id="jf", type="ip", status="Failure", analyzer=a, ip=IP.objects.get(address="1.2.3.4"),
                         level="info", confidence=1, score=1, report_summary={}, report_taxonomy={}, report_full={})
        self.case.category_ai = "Classic phishing"
        self.case.save(update_fields=["category_ai"])
        ticket = self.client.get(self._url()).json()
        self.assertEqual(ticket["threat_classification"]["label"], "Classic phishing")
        self.assertEqual(ticket["analysis_health"]["failed"], 1)
        with mock.patch("connectors.registry.registry.instantiate") as inst, \
             mock.patch("connectors.contrib.thehive.phishing.create_new_alert",
                        return_value={"_id": "~999"}) as cna, \
             mock.patch("connectors.contrib.thehive.phishing.add_observables_to_item"):
            inst.return_value.config = self._cfg()
            self.client.post(self._url())
        description = cna.call_args.args[2]
        self.assertIn("**Threat:** Classic phishing", description)
        self.assertIn("**Analyzers failed:** Shodan", description)

    def test_push_requires_investigator(self):
        self.client.force_authenticate(_make_user("plain", investigator=False))
        self.assertEqual(self.client.post(self._url()).status_code, 403)


@override_settings(ROOT_URLCONF="suspicious.urls")
class EnabledConnectorsViewTests(TestCase):
    def test_lists_enabled_connector_names(self):
        ConnectorState.objects.update_or_create(name="thehive", defaults={"enabled": True})
        ConnectorState.objects.update_or_create(name="misp", defaults={"enabled": False})
        c = APIClient()
        c.force_authenticate(User.objects.create_user("any", password="x"))
        r = c.get("/api/connectors/enabled/")
        self.assertEqual(r.status_code, 200)
        self.assertIn("thehive", r.json()["enabled"])
        self.assertNotIn("misp", r.json()["enabled"])

    def test_says_whether_an_analysis_engine_is_enabled(self):
        ConnectorState.objects.update_or_create(name="cortex", defaults={"enabled": False})
        ConnectorState.objects.update_or_create(name="ai_model", defaults={"enabled": False})
        c = APIClient()
        c.force_authenticate(User.objects.create_user("any", password="x"))
        self.assertFalse(c.get("/api/connectors/enabled/").json()["analysis_engine"])
        ConnectorState.objects.filter(name="cortex").update(enabled=True)
        self.assertTrue(c.get("/api/connectors/enabled/").json()["analysis_engine"])

    def test_requires_auth(self):
        self.assertIn(APIClient().get("/api/connectors/enabled/").status_code, (401, 403))
