from django.contrib.auth.models import Group, User
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APIClient

from case_handler.models import Case, ObservableGroup, ObservableGroupArtifact
from domain_process.models import Domain
from settings.models import CampaignDomainAllowList
from url_process.models import URL


def _user(name, group=None):
    u = User.objects.create_user(username=name, password="pw-12345")
    if group:
        u.groups.add(Group.objects.get_or_create(name=group)[0])
    return u


def _case(user, address):
    group = ObservableGroup.objects.create()
    ObservableGroupArtifact.objects.create(group=group, artifact_type="URL", url=URL.objects.create(address=address))
    return Case.objects.create(reporter=user, description="", observable_group=group)


@override_settings(ROOT_URLCONF="suspicious.urls")
class ExerciseApiTest(TestCase):
    def setUp(self):
        self.analyst = _user("cert", "CERT")
        self.reporter = _user("plain")
        self.client = APIClient()
        self.client.force_authenticate(self.analyst)
        CampaignDomainAllowList.objects.create(domain=Domain.objects.create(value="sim.test"), user=self.analyst)
        self.sim = _case(self.reporter, "https://a.sim.test/x")
        self.real = _case(self.reporter, "https://evil.example/x")

    def _put(self, case, payload, client=None):
        return (client or self.client).put(reverse("investigation-exercise", args=[case.id]), payload, format="json")

    def test_an_analyst_can_mark_a_case_as_an_exercise(self):
        r = self._put(self.real, {"is_exercise": True})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json(), {"is_exercise": True, "exercise_source": "analyst", "exercise_domain": ""})
        self.assertEqual(Case.objects.get(pk=self.real.pk).exercise_source, "analyst")

    def test_an_analyst_can_clear_the_tag_and_it_stays_cleared(self):
        r = self._put(self.sim, {"is_exercise": False})
        self.assertEqual((r.status_code, r.json()["is_exercise"], r.json()["exercise_source"]), (200, False, "analyst"))

    def test_null_hands_the_case_back_to_the_automatic_rule(self):
        self._put(self.sim, {"is_exercise": False})
        r = self._put(self.sim, {"is_exercise": None})
        self.assertEqual(r.json(), {"is_exercise": True, "exercise_source": "auto", "exercise_domain": "sim.test"})

    def test_bad_payloads_are_refused(self):
        for payload in ({}, {"is_exercise": "maybe"}, {"is_exercise": 2}, {"other": True}):
            with self.subTest(payload=payload):
                self.assertEqual(self._put(self.real, payload).status_code, 400)

    def test_a_reporter_without_a_role_cannot_tag(self):
        client = APIClient()
        client.force_authenticate(self.reporter)
        self.assertEqual(self._put(self.real, {"is_exercise": True}, client).status_code, 403)

    def test_an_unknown_case_is_404(self):
        r = self.client.put(reverse("investigation-exercise", args=[999999]), {"is_exercise": True}, format="json")
        self.assertEqual(r.status_code, 404)

    def test_the_detail_and_the_list_carry_the_tag(self):
        from case_handler.exercise import tag_exercise
        tag_exercise(self.sim)
        detail = self.client.get(reverse("investigation-details", args=[self.sim.id])).json()
        infos = detail["case_infos"]
        self.assertTrue(detail["is_exercise"])
        self.assertEqual((infos["is_exercise"], infos["exercise_domain"], infos["exercise_source"]),
                         (True, "sim.test", "auto"))
        rows = {row["id"]: row for row in self.client.get(reverse("investigation-list")).json()["results"]}
        self.assertTrue(rows[self.sim.id]["is_exercise"])
        self.assertFalse(rows[self.real.id]["is_exercise"])

    def test_the_list_can_be_filtered(self):
        from case_handler.exercise import tag_exercise
        tag_exercise(self.sim)
        def ids(q):
            return {row["id"] for row in self.client.get(reverse("investigation-list") + q).json()["results"]}
        self.assertEqual(ids("?exercise=true"), {self.sim.id})
        self.assertEqual(ids("?exercise=false"), {self.real.id})
        self.assertEqual(ids("?exercise=ALL"), {self.sim.id, self.real.id})
        self.assertEqual(ids(""), {self.sim.id, self.real.id})


@override_settings(ROOT_URLCONF="suspicious.urls")
class ExerciseDashboardTest(TestCase):
    def test_the_summary_counts_exercises_without_changing_the_other_numbers(self):
        analyst = _user("cert2", "CERT")
        client = APIClient()
        client.force_authenticate(analyst)
        reporter = _user("rep2")
        Case.objects.create(reporter=reporter, description="", is_exercise=True)
        Case.objects.create(reporter=reporter, description="", is_exercise=True)
        Case.objects.create(reporter=reporter, description="")
        now = timezone.now()
        body = client.get("/api/dashboard/summary/", {"month": now.month, "year": now.year}).json()
        self.assertEqual(body["exercises"], 2)
        self.assertEqual(body["reports"], 3)  # exercise cases still count as reports; the KPI is "of which"
