"""The Submissions list filters and pages on the server: the page asks for one slice, never 100 rows."""
from datetime import datetime, timezone

from django.contrib.auth.models import Group, User
from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from case_handler.models import Case, CaseHasFileOrMail, ObservableGroup
from mail_feeder.models import Mail


def _mail_case(user, **kw):
    mail = Mail.objects.create(
        subject="s", reportedBy="r", date=datetime(2026, 1, 1, tzinfo=timezone.utc), to="t", mail_id="m")
    case = Case.objects.create(description="d", reporter=user, **kw)
    case.fileOrMail = CaseHasFileOrMail.objects.create(case=case, mail=mail)
    case.save()
    return case


@override_settings(ROOT_URLCONF="suspicious.urls")
class SubmissionsFilterTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = User.objects.create_user("cert", "c@x.io", "pw-12345")
        cls.user.groups.add(Group.objects.get_or_create(name="CERT")[0])
        cls.done_safe = _mail_case(cls.user, status="Done", results="Safe")
        cls.new_danger = Case.objects.create(description="x", reporter=cls.user, status="To Do", results="Dangerous")
        cls.ongoing = Case.objects.create(description="y", reporter=cls.user, status="On Going", results="Suspicious")
        Case.objects.filter(pk=cls.ongoing.pk).update(creation_date=datetime(2026, 3, 10, 12, tzinfo=timezone.utc))
        Case.objects.filter(pk=cls.done_safe.pk).update(creation_date=datetime(2026, 5, 1, 12, tzinfo=timezone.utc))

    def setUp(self):
        self.client = APIClient()
        self.client.force_authenticate(self.user)

    def _ids(self, **params):
        r = self.client.get("/api/submissions/", params)
        self.assertEqual(r.status_code, 200, r.content)
        return {row["id"] for row in r.json()["results"]}

    def test_status_filter(self):
        self.assertEqual(self._ids(status="DONE"), {self.done_safe.pk})
        self.assertEqual(self._ids(status="NEW"), {self.new_danger.pk})
        self.assertEqual(self._ids(status="IN_PROGRESS"), {self.ongoing.pk})

    def test_result_filter(self):
        self.assertEqual(self._ids(result="DANGEROUS"), {self.new_danger.pk})

    def test_type_filter(self):
        self.assertEqual(self._ids(type="MAIL"), {self.done_safe.pk})
        self.assertEqual(self._ids(type="UNKNOWN"), {self.new_danger.pk, self.ongoing.pk})

    def test_date_range_is_inclusive_of_both_days(self):
        self.assertEqual(self._ids(from_date="2026-03-10", to_date="2026-03-10"), {self.ongoing.pk})
        self.assertEqual(self._ids(from_date="2026-05-01", to_date="2026-05-01"), {self.done_safe.pk})

    def test_filters_combine_and_page_counts_the_filtered_set(self):
        r = self.client.get("/api/submissions/", {"status": "DONE", "result": "SAFE", "page_size": 1})
        self.assertEqual(r.json()["count"], 1)
        r = self.client.get("/api/submissions/", {"status": "DONE", "result": "DANGEROUS"})
        self.assertEqual(r.json()["count"], 0)

    def test_a_filtered_set_pages_past_the_first_hundred(self):
        Case.objects.bulk_create([Case(description="n", reporter=self.user, status="Done") for _ in range(120)])
        r = self.client.get("/api/submissions/", {"status": "DONE", "page_size": 50, "page": 3})
        body = r.json()
        self.assertEqual((body["count"], len(body["results"])), (121, 21))

    def test_an_unknown_filter_value_is_a_400(self):
        r = self.client.get("/api/submissions/", {"status": "BOGUS"})
        self.assertEqual(r.status_code, 400)
        r = self.client.get("/api/submissions/", {"from_date": "not-a-date"})
        self.assertEqual(r.status_code, 400)


    def test_a_multi_indicator_case_shows_as_type_unknown_so_that_filter_finds_it(self):
        group_case = Case.objects.create(description="g", reporter=self.user, observable_group=ObservableGroup.objects.create())
        row = next(r for r in self.client.get("/api/submissions/").json()["results"] if r["id"] == group_case.pk)
        self.assertEqual(row["type"], "UNKNOWN")
        self.assertIn(group_case.pk, self._ids(type="UNKNOWN"))
