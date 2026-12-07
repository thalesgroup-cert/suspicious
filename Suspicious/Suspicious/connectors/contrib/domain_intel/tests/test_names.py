from django.test import SimpleTestCase

from connectors.contrib.domain_intel.names import distance, find_lookalike, registrable, skeleton

OURS = ["meridiangroup.com", "paypal.com", "corp-group.co.uk", "ibm.com", "mail.net"]


def kind(host, ours=OURS):
    found = find_lookalike(host, ours)
    return (found.kind, found.company) if found else None


class RegistrableTest(SimpleTestCase):
    def test_label_and_public_suffix(self):
        self.assertEqual(registrable("login.corp.co.uk").domain, "corp.co.uk")
        self.assertEqual(registrable("WWW.Example.COM.").domain, "example.com")
        self.assertFalse(registrable("xn--pypal-4ve.com").label.startswith("xn--"))  # punycode decoded

    def test_a_tenant_of_a_free_host_is_its_own_domain(self):
        for host, domain in (("acme-login.github.io", "acme-login.github.io"), ("a.b.pages.dev", "b.pages.dev"),
                             ("evil.workers.dev", "evil.workers.dev"), ("www.example.com", "example.com")):
            self.assertEqual(registrable(host).domain, domain, host)
        self.assertEqual(registrable("meridian-sso.pages.dev").label, "meridian-sso")

    def test_a_look_alike_on_a_free_host_is_seen(self):
        self.assertEqual(kind("meridiangroup-login.pages.dev"), ("contains_company_name", "meridiangroup.com"))

    def test_nothing_to_judge(self):
        self.assertEqual(registrable("evil.test").domain, "evil.test")  # unknown top-level domain
        for host in ("", None, "10.0.0.1", "[::1]", "a" * 300 + ".com", "localhost", ".com"):
            self.assertIsNone(registrable(host), host)


class SkeletonTest(SimpleTestCase):
    def test_what_the_eye_confuses(self):
        self.assertEqual(skeleton("paypa1"), skeleton("paypal"))
        self.assertEqual(skeleton("rnail"), skeleton("mail"))
        self.assertEqual(skeleton("paypаl"), skeleton("paypal"))  # Cyrillic а
        self.assertEqual(skeleton("micr0soft"), skeleton("microsoft"))
        self.assertEqual(skeleton("pay-pal"), skeleton("paypal"))
        self.assertEqual(skeleton("café"), skeleton("cafe"))
        self.assertNotEqual(skeleton("paypal"), skeleton("paypay"))


class DistanceTest(SimpleTestCase):
    def test_edits_and_swaps(self):
        self.assertEqual(distance("paypal", "paypal"), 0)
        self.assertEqual(distance("paypal", "paypl"), 1)
        self.assertEqual(distance("paypal", "paypall"), 1)
        self.assertEqual(distance("paypal", "pyapal"), 1)  # swap
        self.assertEqual(distance("paypal", "peypil"), 2)
        self.assertEqual(distance("paypal", "google", limit=2), 3)  # capped at limit + 1
        self.assertEqual(distance("a", "abcdef"), 3)


class FindLookalikeTest(SimpleTestCase):
    def test_each_way_to_imitate(self):
        self.assertEqual(kind("meridiangroup.org"), ("other_tld", "meridiangroup.com"))
        self.assertEqual(kind("paypal.net"), ("other_tld", "paypal.com"))
        self.assertEqual(kind("paypa1.com"), ("lookalike_characters", "paypal.com"))
        self.assertEqual(kind("paypаl.com"), ("lookalike_characters", "paypal.com"))
        self.assertEqual(kind("xn--paypl-7ve.com"), ("lookalike_characters", "paypal.com"))
        self.assertEqual(kind("paypall.com"), ("close_spelling", "paypal.com"))
        self.assertEqual(kind("pyapal.com"), ("close_spelling", "paypal.com"))
        self.assertEqual(kind("corp-groop.co.uk"), ("close_spelling", "corp-group.co.uk"))
        self.assertEqual(kind("corp-group-login.co.uk"), None)
        self.assertEqual(kind("meridiangruop.net"), ("close_spelling", "meridiangroup.com"))

    def test_the_company_name_inside_another_name(self):
        self.assertEqual(kind("secure-meridiangroup-login.net"), ("contains_company_name", "meridiangroup.com"))
        self.assertIsNone(kind("meridiangroupie-shop.net"))  # run together with another word: not a token
        self.assertIsNone(kind("secure-paypal-login.com"))   # paypal is too short for this rule

    def test_the_company_itself_and_its_subdomains_are_never_reported(self):
        for host in ("paypal.com", "www.paypal.com", "login.corp-group.co.uk", "a.b.meridiangroup.com"):
            self.assertIsNone(kind(host), host)

    def test_short_names_and_unrelated_domains_are_left_alone(self):
        self.assertIsNone(kind("ibn.com"))   # ibm is too short to judge
        self.assertIsNone(kind("ibm.net"))
        for host in ("google.com", "example.org", "bbc.co.uk", "10.1.2.3", "", "localhost"):
            self.assertIsNone(kind(host), host)

    def test_no_company_domain_means_no_finding(self):
        self.assertIsNone(kind("paypa1.com", ours=[]))
