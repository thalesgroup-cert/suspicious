"""Case.narration on the investigation and submission detail: shown while it matches the verdict, to whoever
sees the verdict explanation of that case (investigators on the investigation page; the reporter of the case on
the submission, whose report already carries the explanation)."""
from django.contrib.auth.models import Group, User
from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from case_handler.models import Case

_TEXT = "The analyzers found a sign-in page imitating a known brand."


def _narration(results="Dangerous", score=9.0, confidence=80):
    return {"text": _TEXT, "provider": "ollama", "model": "example-model",
            "generated_at": "2026-12-01T10:00:00+00:00", "verdict": [results, score, confidence]}


@override_settings(ROOT_URLCONF="suspicious.urls")
class CaseNarrationApiTest(TestCase):
    def setUp(self):
        self.analyst = User.objects.create_user(username="analyst", password="pw-12345")
        self.analyst.groups.add(Group.objects.get_or_create(name="CERT")[0])
        self.owner = User.objects.create_user(username="owner", password="pw-12345")
        self.case = Case.objects.create(description="d", reporter=self.owner, results="Dangerous",
                                        final_score=9.0, final_confidence=80.0, narration=_narration())
        self.client = APIClient()

    def _get(self, user, url):
        self.client.force_authenticate(user)
        return self.client.get(url)

    def _urls(self):
        return (f"/api/investigations/{self.case.pk}/", f"/api/submissions/{self.case.pk}/")

    def test_investigator_sees_the_narration_on_both_details(self):
        for url in self._urls():
            with self.subTest(url):
                body = self._get(self.analyst, url).json()
                self.assertEqual(body["narration"], {
                    "text": _TEXT, "model": "example-model", "generated_at": "2026-12-01T10:00:00+00:00",
                })  # only what the reader needs: no provider, no verdict key

    def test_reporter_sees_it_on_the_submission_and_cannot_open_the_investigation(self):
        self.assertEqual(self._get(self.owner, f"/api/submissions/{self.case.pk}/").json()["narration"]["text"], _TEXT)
        self.assertIn(self._get(self.owner, f"/api/investigations/{self.case.pk}/").status_code, (403, 404))

    def test_narration_of_an_older_verdict_is_null(self):
        Case.objects.filter(pk=self.case.pk).update(results="Safe", final_score=0.0)
        for url in self._urls():
            with self.subTest(url):
                self.assertIsNone(self._get(self.analyst, url).json()["narration"])

    def test_no_narration_is_null(self):
        Case.objects.filter(pk=self.case.pk).update(narration=None)
        for url in self._urls():
            with self.subTest(url):
                self.assertIsNone(self._get(self.analyst, url).json()["narration"])

    def test_another_user_cannot_open_the_submission(self):
        stranger = User.objects.create_user(username="stranger", password="pw-12345")
        self.assertIn(self._get(stranger, f"/api/submissions/{self.case.pk}/").status_code, (403, 404))

    def test_a_non_integral_score_still_shows(self):
        score = 22 / 3
        Case.objects.filter(pk=self.case.pk).update(final_score=score, narration=_narration(score=score))
        for url in self._urls():
            with self.subTest(url):
                self.assertEqual(self._get(self.analyst, url).json()["narration"]["text"], _TEXT)
