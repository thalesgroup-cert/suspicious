"""The schema declares the month and year limits the API enforces, so a client (or a fuzzer) is not invited to send
values that are refused with a 400."""
from django.test import SimpleTestCase
from drf_spectacular.generators import SchemaGenerator

ENFORCED = [  # operations that refuse a month outside 1-12 and a year outside 2000-2100
    "/api/dashboard/summary/",
    "/api/home/summary/",
    "/api/stats/monthly-cases/",
    "/api/stats/monthly-cases/aggregate/",
    "/api/stats/monthly-reporters/",
    "/api/stats/total-cases/",
    "/api/stats/user-cases/aggregate/",
]


class SchemaMonthYearLimitsTest(SimpleTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.paths = SchemaGenerator().get_schema(request=None, public=True)["paths"]

    def params(self, path):
        return {p["name"]: p["schema"] for p in self.paths[path]["get"].get("parameters", [])}

    def test_month_is_an_integer_from_1_to_12(self):
        for path in ENFORCED:
            with self.subTest(path=path):
                s = self.params(path)["month"]
                self.assertEqual((s.get("type"), s.get("minimum"), s.get("maximum")), ("integer", 1, 12))

    def test_year_is_an_integer_from_2000_to_2100(self):
        for path in ENFORCED:
            with self.subTest(path=path):
                s = self.params(path)["year"]
                self.assertEqual((s.get("type"), s.get("minimum"), s.get("maximum")), ("integer", 2000, 2100))
