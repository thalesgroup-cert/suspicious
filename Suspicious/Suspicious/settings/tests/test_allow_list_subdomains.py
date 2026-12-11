from django.contrib.auth import get_user_model
from django.test import SimpleTestCase, TestCase

from connectors.contrib.misp.internal import allow_listed_domains, is_allow_listed
from domain_process.models import Domain
from score_process.scoring.cortex_analyzers.allow_list import SAFE_DW, check_allow_list
from settings.allow_lists import parent_domains, subdomain_allow_listed
from settings.models import AllowListDomain, DenyListDomain


class ParentDomainsTest(SimpleTestCase):
    def test_parents_are_nearest_first_and_never_a_bare_tld(self):
        self.assertEqual(parent_domains("a.b.example.com"), ["b.example.com", "example.com"])
        self.assertEqual(parent_domains("example.com"), [])
        self.assertEqual(parent_domains("com"), [])
        self.assertEqual(parent_domains(None), [])
        self.assertEqual(parent_domains("A.Example.COM."), ["example.com"])


class SubdomainAllowListTest(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user(username="sd", password="x")

    def _list(self, value, include):
        return AllowListDomain.objects.create(
            domain=Domain.objects.get_or_create(value=value)[0], user=self.user, include_subdomains=include)

    def test_off_by_default_so_a_listed_host_does_not_clear_its_subdomains(self):
        self._list("github.io", False)
        self.assertFalse(subdomain_allow_listed("evil.github.io"))
        self.assertEqual(check_allow_list("https://evil.github.io/x", "url").DomainAllowList, None)

    def test_opt_in_covers_every_level_below_but_not_look_alikes(self):
        self._list("corp.example", True)
        for host in ("mail.corp.example", "a.b.corp.example"):
            self.assertTrue(subdomain_allow_listed(host), host)
        for host in ("evilcorp.example", "corp.example.evil.test", "example"):
            self.assertFalse(subdomain_allow_listed(host), host)

    def test_the_scoring_check_uses_it_for_urls_and_domains(self):
        self._list("corp.example", True)
        self.assertEqual(check_allow_list("https://mail.corp.example/login", "url").DomainAllowList, SAFE_DW)
        self.assertEqual(check_allow_list("mail.corp.example", "domain").DomainAllowList, SAFE_DW)

    def test_a_deny_listed_subdomain_still_wins(self):
        self._list("corp.example", True)
        DenyListDomain.objects.create(domain=Domain.objects.create(value="bad.corp.example"), user=self.user)
        self.assertIsNone(check_allow_list("https://bad.corp.example/", "url").DomainAllowList)
        self.assertEqual(check_allow_list("https://ok.corp.example/", "url").DomainAllowList, SAFE_DW)

    def test_a_deny_listed_parent_stops_the_subdomain_rule(self):
        self._list("corp.example", True)
        DenyListDomain.objects.create(domain=Domain.objects.get(value="corp.example"), user=self.user)
        self.assertFalse(subdomain_allow_listed("mail.corp.example"))

    def test_misp_matches_subdomains_only_for_opted_in_entries(self):
        self._list("corp.example", True)
        self._list("github.io", False)
        listed = allow_listed_domains()
        self.assertTrue(is_allow_listed("mail.corp.example", listed))
        self.assertTrue(is_allow_listed("corp.example", listed))
        self.assertFalse(is_allow_listed("evil.github.io", listed))
        self.assertTrue(is_allow_listed("github.io", listed))
