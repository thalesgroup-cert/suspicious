"""The directory is searched by the person's canonical email, not by the username: an SSO account is named by an employee id."""
from unittest.mock import MagicMock, patch

from django.test import SimpleTestCase

from profiles.profiles_utils.ldap import Ldap

CONFIG = {"base_dn": "dc=meridian,dc=example"}
ALIASES = {"corp.com.au": "au.corp.example"}


def filter_for(instance):
    server = MagicMock()
    server.search_s.return_value = []
    with patch("profiles.profiles_utils.ldap._ldap_config", return_value=CONFIG), \
         patch("settings.config.get_section", return_value={"domain_aliases": ALIASES}):
        Ldap.get_search_results(instance, server)
    return server.search_s.call_args[0][2]


class SearchByAddressTest(SimpleTestCase):
    def test_an_sso_account_is_searched_by_its_email_not_its_employee_id(self):
        used = filter_for(MagicMock(username="E12345", email="Tom.Mehan@au.corp.example"))
        self.assertIn("(mail=tom.mehan@au.corp.example)", used)
        self.assertNotIn("E12345", used)

    def test_an_email_on_an_alias_domain_is_searched_as_the_canonical_address(self):
        self.assertIn("(mail=tom.mehan@au.corp.example)", filter_for(MagicMock(username="x", email="tom.mehan@corp.com.au")))

    def test_an_account_without_an_email_falls_back_to_its_username(self):
        self.assertIn("(mail=ann.lee@au.corp.example)", filter_for(MagicMock(username="Ann.Lee@corp.com.au", email="")))

    def test_the_address_is_still_escaped(self):
        used = filter_for(MagicMock(username="E1", email="x)(mail=*@au.corp.example"))
        self.assertNotIn(")(mail=*)", used)
        self.assertIn(r"\28mail=\2a", used)

    def test_the_rest_of_the_filter_is_unchanged(self):
        used = filter_for(MagicMock(username="E1", email="a@au.corp.example"))
        self.assertEqual(used, "(&(mail=a@au.corp.example)(Tpresent=true)(!(ou=admin))(!(TpreferredFirstName=Test)))")
