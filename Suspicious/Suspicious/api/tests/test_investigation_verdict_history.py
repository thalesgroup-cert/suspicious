from django.contrib.auth.models import Group, User
from django.test import TestCase, override_settings
from django.urls import reverse
from rest_framework.test import APIClient

from case_handler.models import Case, CaseVerdict, record_verdict


@override_settings(ROOT_URLCONF="suspicious.urls")
class InvestigationVerdictHistoryTest(TestCase):
    def setUp(self):
        user = User.objects.create_user(username="vh", password="pw-12345")
        user.groups.add(Group.objects.get_or_create(name="CERT")[0])
        self.client = APIClient()
        self.client.force_authenticate(user)
        self.case = Case.objects.create(description="d", reporter=user, results="Safe", final_score=1.0, final_confidence=0.9)

    def history(self):
        return self.client.get(reverse("investigation-details", args=[self.case.id])).data["verdict_history"]

    def test_a_case_with_one_verdict_has_no_history_to_show(self):
        self.assertEqual(self.history(), [])
        record_verdict(self.case)
        self.assertEqual(self.history(), [])

    def test_a_reassessed_case_lists_every_verdict_oldest_first(self):
        record_verdict(self.case)
        self.case.results, self.case.final_score = "Dangerous", 9.0
        record_verdict(self.case, CaseVerdict.Reason.RECHECK, {"previous": "Safe", "stage": 2})
        rows = self.history()
        self.assertEqual([r["reason"] for r in rows], ["initial", "recheck"])
        self.assertEqual([r["classification"] for r in rows], ["SAFE", "DANGEROUS"])
        self.assertEqual((rows[0]["previous"], rows[1]["previous"]), (None, "SAFE"))
        self.assertEqual(rows[1]["score"], 9.0)
        self.assertEqual(set(rows[0]), {"at", "reason", "classification", "score", "confidence", "previous"})
