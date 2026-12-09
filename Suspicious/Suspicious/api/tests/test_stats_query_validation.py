"""Out-of-range month and year are a 400 on the stats lists and the home summary, never a 500 (found by fuzzing)."""
from django.contrib.auth.models import User
from rest_framework.test import APITestCase

LISTS = ["/api/stats/monthly-cases/", "/api/stats/monthly-reporters/", "/api/stats/total-cases/"]
BAD = ["month=0", "month=13", "month=-1", "month=abc", "year=0", "year=1", "year=99999999", "year=abc", "month=0&year=0&limit=0&offset=0&id=0"]


class StatsQueryValidationTest(APITestCase):
    def setUp(self):
        self.client.force_authenticate(User.objects.create_user("v1", password="x"))

    def test_a_bad_month_or_year_is_a_400_on_every_stats_list(self):
        for url in LISTS:
            for query in BAD:
                with self.subTest(url=url, query=query):
                    self.assertEqual(self.client.get(f"{url}?{query}").status_code, 400)

    def test_a_bad_month_or_year_is_a_400_on_the_home_summary(self):
        for query in BAD:
            with self.subTest(query=query):
                self.assertEqual(self.client.get(f"/api/home/summary/?{query}").status_code, 400)

    def test_good_values_and_no_values_still_work(self):
        for url in LISTS + ["/api/home/summary/"]:
            for query in ("", "month=10&year=2026", "month=12", "year=2026"):
                with self.subTest(url=url, query=query):
                    self.assertEqual(self.client.get(f"{url}?{query}").status_code, 200)
