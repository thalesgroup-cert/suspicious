from django.test import SimpleTestCase

from profiles.profiles_utils.scope import parse_scope_groups


class ParseScopeGroupsTest(SimpleTestCase):
    def test_a_repeated_name_counts_once_and_order_stays(self):
        self.assertEqual(parse_scope_groups("RO|AU|RO"), ["RO", "AU"])
