from unittest import mock

from django.contrib.auth.models import Group, User
from django.test import TestCase, override_settings
from django.urls import reverse
from rest_framework.test import APIClient

from case_handler.models import Case, LifecycleState
from api.views import investigations as views


def _user(name, group=None):
    u = User.objects.create_user(username=name, email=f"{name}@x.test", password="pw-12345")
    if group:
        u.groups.add(Group.objects.get_or_create(name=group)[0])
    return u


@override_settings(ROOT_URLCONF="suspicious.urls")
class ReviewedApiTest(TestCase):
    def setUp(self):
        self.analyst = _user("cert", "CERT")
        self.reporter = _user("plain")
        self.client = APIClient()
        self.client.force_authenticate(self.analyst)
        self.case = Case.objects.create(reporter=self.reporter, description="")
        self.other = Case.objects.create(reporter=self.reporter, description="")

    def _edit(self, case):
        return self.client.patch(
            reverse("investigation-edit-global", args=[case.id]),
            {"score": 8, "confidence": 90, "classification": "DANGEROUS"}, format="json",
        )

    def test_a_new_case_is_not_reviewed(self):
        self.assertIsNone(Case.objects.get(pk=self.case.pk).reviewed_at)
        row = self.client.get(reverse("investigation-list")).json()["results"][0]
        self.assertFalse(row["is_reviewed"])

    def test_saving_a_verdict_marks_the_case_with_who_and_when(self):
        r = self._edit(self.case)
        self.assertEqual(r.status_code, 200)
        infos = r.json()["case_infos"]
        self.assertEqual(infos["reviewed_by"], "cert@x.test")
        self.assertTrue(infos["reviewed_at"])
        case = Case.objects.get(pk=self.case.pk)
        self.assertEqual(case.reviewed_by, self.analyst)
        self.assertIsNone(Case.objects.get(pk=self.other.pk).reviewed_at)

    def test_the_list_filters_on_reviewed(self):
        self._edit(self.case)
        url = reverse("investigation-list")
        ids = lambda q: {r["id"] for r in self.client.get(url, q).json()["results"]}  # noqa: E731
        self.assertEqual(ids({"reviewed": "true"}), {self.case.id})
        self.assertEqual(ids({"reviewed": "false"}), {self.other.id})
        self.assertEqual(ids({}), {self.case.id, self.other.id})
        self.assertEqual(self.client.get(url, {"reviewed": "maybe"}).status_code, 400)

    def test_a_redo_of_the_analysis_clears_the_mark(self):
        self._edit(self.case)
        Case.objects.filter(pk=self.case.pk).update(lifecycle_state=LifecycleState.FINALIZED)
        case = Case.objects.get(pk=self.case.pk)
        with mock.patch.object(views, "collect_case_targets", return_value=[(case, "url")]), \
                mock.patch.object(views, "transition"), mock.patch.object(views, "dispatch_case_analysis"):
            code, _ = views._redo_analysis(case)
        self.assertEqual(code, 202)
        case = Case.objects.get(pk=self.case.pk)
        self.assertIsNone(case.reviewed_at)
        self.assertIsNone(case.reviewed_by)

    def test_deleting_the_reviewer_keeps_the_case(self):
        # reviewed_by only; last_update_by is a separate, older FK that cascades.
        gone = _user("gone", "CERT")
        Case.objects.filter(pk=self.case.pk).update(reviewed_by=gone, reviewed_at="2026-11-30T10:00:00Z")
        gone.delete()
        case = Case.objects.get(pk=self.case.pk)
        self.assertIsNone(case.reviewed_by)
        self.assertIsNotNone(case.reviewed_at)
