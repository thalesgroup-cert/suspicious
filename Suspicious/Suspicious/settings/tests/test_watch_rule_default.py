from django.test import SimpleTestCase

from settings.models import WatchRule


class WatchRuleConditionsDefaultTests(SimpleTestCase):
    def test_the_database_fills_conditions_for_code_that_does_not_know_it(self):
        self.assertTrue(WatchRule._meta.get_field("conditions").has_db_default())
