from datetime import datetime, timezone as dt_tz

from django.contrib.auth.models import Group, User
from rest_framework.test import APITestCase

from case_handler.models import Case, Status
from dashboard.models import UserCasesMonthlyStats


class HomeSummaryTests(APITestCase):
    URL = "/api/home/summary/?month=10&year=2026"

    def _get(self, user):
        self.client.force_authenticate(user)
        return self.client.get(self.URL)

    def _case(self, user, month=10, results="Safe", status=Status.DONE):
        case = Case.objects.create(description="d", reporter=user, status=status, results=results)
        Case.objects.filter(pk=case.pk).update(creation_date=datetime(2026, month, 5, tzinfo=dt_tz.utc))

    def test_counts_are_the_cases_not_the_stored_counter(self):
        user = User.objects.create_user("u1", password="x")
        other = User.objects.create_user("other", password="x")
        UserCasesMonthlyStats.objects.create(
            user=user, month="10", year="2026", total_cases=17, safe_cases=17
        )
        self._case(user)
        self._case(user, results="Dangerous")
        self._case(user, results="Dangerous", status=Status.ONGOING)  # no verdict yet
        self._case(user, month=9)
        self._case(other)
        data = self._get(user).data
        self.assertEqual(data["monthly"]["user_items"], 3)
        self.assertEqual(data["monthly"]["everyone_items"], 4)
        self.assertEqual(
            data["danger_counts"],
            {"safe": 1, "inconclusive": 0, "suspicious": 0, "dangerous": 1},
        )
        self.assertIn("You have submitted 3 items", data["spotlight"]["description"])

    def test_regular_user_without_stats(self):
        user = User.objects.create_user("u2", password="x")
        data = self._get(user).data
        self.assertEqual(data["monthly"]["user_items"], 0)
        self.assertEqual(
            data["spotlight"]["description"], "You have submitted 0 items this month."
        )

    def test_cert_spotlight_unchanged(self):
        user = User.objects.create_user("u3", password="x")
        user.groups.add(Group.objects.get_or_create(name="CERT")[0])
        data = self._get(user).data
        self.assertTrue(
            data["spotlight"]["description"].startswith(
                "There have been 0 submitted cases this month."
            )
        )

    def test_ciso_without_scope(self):
        user = User.objects.create_user("u4", password="x")
        user.groups.add(Group.objects.get_or_create(name="CISO")[0])
        data = self._get(user).data
        self.assertTrue(data["show_scope_modal"])
        self.assertIn("user_items", data["monthly"])
        self.assertEqual(
            data["spotlight"]["description"],
            "Choose your scope to see activity for it.",
        )
        self.assertEqual(data["spotlight"]["cta_path"], "/dashboard")

    def test_regular_user_singular(self):
        user = User.objects.create_user("u5", password="x")
        self._case(user)
        self.assertEqual(
            self._get(user).data["spotlight"]["description"],
            "You have submitted 1 item this month.",
        )
