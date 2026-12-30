from django.contrib.auth.models import Group, User
from django.test import TestCase, override_settings
from django.utils import timezone
from rest_framework.test import APIClient

from ai_model.models import AiAssessment
from case_handler.models import (
    Case, CaseHasFileOrMail, ObservableGroup, ObservableGroupArtifact, record_verdict,
)
from connectors.models import ConnectorState
from ip_process.models import IP
from mail_feeder.models import Mail
from url_process.models import URL


def _user(name, *, cert=False):
    u = User.objects.create_user(username=name, password="pw-12345")
    if cert:
        u.groups.add(Group.objects.get_or_create(name="CERT")[0])
    return u


def _enable(name, enabled=True):
    ConnectorState.objects.update_or_create(name=name, defaults={"enabled": enabled})


@override_settings(ROOT_URLCONF="suspicious.urls", APP_VERSION="9.9.9")
class OcsfReportTests(TestCase):
    def setUp(self):
        _enable("ocsf")
        self.analyst = _user("analyst", cert=True)
        self.reporter = _user("reporter")
        group = ObservableGroup.objects.create()
        ObservableGroupArtifact.objects.create(
            group=group, artifact_type="IP", ip=IP.objects.create(address="203.0.113.7"))
        ObservableGroupArtifact.objects.create(
            group=group, artifact_type="URL", url=URL.objects.create(address="http://evil.test/a"))
        self.case = Case.objects.create(
            description="Reported by SOC", reporter=self.reporter, observable_group=group,
            status="Done", results="Dangerous", final_score=9.0, final_confidence=82.0,
            finalized_at=timezone.now(),
            verdict_explanation={"analyst_paragraph": "The address is a known C2 host.",
                                 "reporter_paragraph": "This indicator is dangerous."},
        )

    def _get(self, case=None, user=None):
        client = APIClient()
        client.force_authenticate(user or self.analyst)
        return client.get(f"/api/cases/{(case or self.case).id}/report.ocsf.json")

    def _mail_case(self, **fields):
        mail = Mail.objects.create(
            subject="Urgent Wire Transfer", reportedBy="reporter@corp.test",
            mail_from="Boss <boss@evil.test>", to="a@corp.test, B <b@corp.test>",
            mail_id="<msg-1@evil.test>", date=timezone.now(),
        )
        values = {"status": "Done", "results": "Dangerous", "final_score": 9.0, "final_confidence": 90.0,
                  "finalized_at": timezone.now(), **fields}
        case = Case.objects.create(description="", reporter=self.reporter, **values)
        case.fileOrMail = CaseHasFileOrMail.objects.create(case=case, mail=mail)
        case.save(update_fields=["fileOrMail"])
        return case

    def test_is_not_found_while_the_connector_is_off(self):
        _enable("ocsf", False)
        self.assertEqual(self._get().status_code, 404)

    def test_detection_finding_for_an_indicator_case(self):
        r = self._get()
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r["Content-Type"].startswith("application/json"))
        f = r.json()
        self.assertEqual(
            (f["class_uid"], f["category_uid"], f["activity_id"], f["type_uid"]), (2004, 2, 1, 200401))
        self.assertEqual(f["time"], int(self.case.finalized_at.timestamp() * 1000))
        self.assertEqual((f["severity_id"], f["severity"]), (4, "High"))
        self.assertEqual((f["confidence_score"], f["confidence_id"]), (82, 3))
        self.assertNotIn("risk_score", f)  # the app shows no score for indicator cases
        self.assertEqual(f["message"], "This indicator is dangerous.")
        self.assertEqual(f["metadata"]["version"], "1.9.0")
        self.assertEqual(f["metadata"]["product"]["version"], "9.9.9")
        self.assertEqual(f["finding_info"]["uid"], f"suspicious-case-{self.case.id}")
        self.assertIn("The address is a known C2 host.", f["finding_info"]["desc"])
        self.assertEqual(f["finding_info"]["analytic"]["type_id"], 1)
        self.assertEqual(
            {(o["type_id"], o["value"]) for o in f["observables"]},
            {(2, "203.0.113.7"), (6, "http://evil.test/a")})
        self.assertEqual(f["unmapped"], {"suspicious_case_id": self.case.id, "suspicious_verdict": "Dangerous"})
        self.assertNotIn("evidences", f)

    def test_severity_follows_the_verdict(self):
        for verdict, severity_id in (("Safe", 1), ("AllowListed", 1), ("Inconclusive", 0),
                                     ("Suspicious", 3), ("Dangerous", 4), ("Failure", 0)):
            Case.objects.filter(pk=self.case.pk).update(results=verdict)
            self.assertEqual(self._get().json()["severity_id"], severity_id, verdict)

    def test_mail_case_carries_the_email_and_a_risk_score(self):
        case = self._mail_case()
        f = self._get(case).json()
        self.assertEqual(f["risk_score"], 90)
        self.assertEqual(f["evidences"], [{"email": {
            "subject": "Urgent Wire Transfer", "from": "boss@evil.test",
            "to": ["a@corp.test", "b@corp.test"], "message_uid": "<msg-1@evil.test>",
        }}])
        self.assertIn((5, "boss@evil.test"), {(o["type_id"], o["value"]) for o in f["observables"]})

    def test_a_changed_verdict_is_an_update(self):
        record_verdict(self.case)
        self.assertEqual(self._get().json()["activity_id"], 1)
        self.case.results = "Safe"
        self.case.save(update_fields=["results"])
        f = self._get().json()
        self.assertEqual((f["activity_id"], f["type_uid"]), (2, 200402))

    def test_refuses_a_case_that_is_not_finalised(self):
        Case.objects.filter(pk=self.case.pk).update(status="On Going", finalized_at=None)
        self.assertEqual(self._get().status_code, 409)

    def test_only_those_who_can_open_the_case_get_it(self):
        self.assertEqual(self._get(user=self.reporter).status_code, 200)
        self.assertEqual(self._get(user=_user("someone-else")).status_code, 404)
        self.assertIn(APIClient().get(f"/api/cases/{self.case.id}/report.ocsf.json").status_code, (401, 403))

    def test_names_the_ai_model_only_while_its_connector_is_on(self):
        case = self._mail_case()
        AiAssessment.objects.create(
            case=case, model_version="v3.2", result="DANGEROUS", sub_class="bec", score=9.2,
            confidence=91.0, tier="high", probabilities={"DANGEROUS": 0.91, "SAFE": 0.09})
        _enable("ai_model", False)
        self.assertNotIn("related_analytics", self._get(case).json()["finding_info"])
        _enable("ai_model")
        for user in (self.analyst, self.reporter):
            analytics = self._get(case, user).json()["finding_info"]["related_analytics"]
            self.assertEqual(analytics, [{
                "name": "AI mail classifier", "type_id": 4, "type": "Learning (ML/DL)", "version": "v3.2",
            }])
