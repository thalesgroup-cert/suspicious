from django.test import SimpleTestCase

from connectors.contrib.url_evidence.facts import evaluate, total

OURS = frozenset({"meridiangroup.com"})


def keys(url, company=OURS):
    return [f.key for f in evaluate(url, company)]


class FactsTest(SimpleTestCase):
    def test_an_ordinary_link_has_no_facts(self):
        for url in ("https://example.com/", "https://www.microsoft.com/en-us/security", "https://meridiangroup.com/hr/policy"):
            self.assertEqual(keys(url), [], url)

    def test_domain_like_userinfo(self):
        self.assertEqual(keys("https://login.microsoft.com@evil.example.org/x"), ["userinfo_domain"])
        self.assertEqual(keys("https://user:pass@example.com/"), [])

    def test_bare_and_disguised_addresses(self):
        self.assertEqual(keys("http://192.168.1.1/a"), ["ip_host"])
        for url in ("http://0x7f000001/a", "http://3232235777/a", "http://127.1/a", "http://0300.0250.1.1/a"):
            self.assertEqual(keys(url), ["ip_host_disguised"], url)

    def test_slash_lookalike_in_the_host(self):
        self.assertIn("lookalike_slash", keys("https://example.com∕evil.test/"))

    def test_free_hosting_and_dynamic_dns(self):
        self.assertEqual(keys("https://alice.github.io/login"), ["free_hosting"])
        self.assertEqual(keys("https://evil.pages.dev/"), ["free_hosting"])
        self.assertEqual(keys("https://x.duckdns.org/"), ["free_hosting", "dynamic_dns"])
        self.assertEqual(keys("https://github.io/"), [])

    def test_company_name_on_another_host(self):
        self.assertEqual(keys("https://meridiangroup.evil-site.com/login"), ["brand_on_other_host"])
        self.assertEqual(keys("https://meridiangroup-secure.com/"), ["brand_on_other_host"])
        self.assertEqual(keys("https://mail.meridiangroup.com/"), [])
        self.assertEqual(keys("https://meridiangroup.evil-site.com/login", frozenset()), [])

    def test_watcher_keywords_count_as_names_of_ours(self):
        brands = frozenset({"meridian"})
        found = [f.key for f in evaluate("https://meridian-payroll.evil-site.com/login", frozenset(), brands)]
        self.assertEqual(found, ["brand_on_other_host"])
        self.assertIn("one of ours", evaluate("https://meridian.evil-site.com/", frozenset(), brands)[0].note)
        self.assertEqual(evaluate("https://example.com/", frozenset(), brands), [])
        self.assertEqual(evaluate("https://meridian.evil-site.com/", frozenset(), frozenset()), [])

    def test_an_address_in_the_link_plain_or_encoded(self):
        self.assertEqual(keys("https://example.com/p?e=jordan.kim@meridian.example"), ["address_in_url"])
        self.assertEqual(keys("https://example.com/p?e=jordan.kim%40meridian.example"), ["address_in_url"])
        self.assertEqual(keys("https://example.com/p?e=am9yZGFuLmtpbUBtZXJpZGlhbi5leGFtcGxl"), ["address_in_url"])

    def test_an_inner_url_is_judged_and_costs_nothing_by_itself(self):
        self.assertEqual(keys("https://t.example.net/r?u=https%3A%2F%2Fexample.org%2Fa"), [])
        self.assertEqual(keys("https://t.example.net/r?u=https%3A%2F%2Fevil.pages.dev%2Fa"), ["inner_free_hosting"])
        twice = "https://t.example.net/r?u=" + "https%253A%252F%252F0x7f000001%252Fa"
        self.assertEqual(keys(twice), ["inner_ip_host_disguised"])

    def test_nesting_stops_at_three_layers(self):
        url = "http://0x7f000001/"
        for _ in range(5):
            url = "https://t.example.net/r?u=" + url.replace(":", "%3A").replace("/", "%2F")
        self.assertLessEqual(len(keys(url)), 3)

    def test_groups_are_capped_so_correlated_facts_count_once(self):
        facts = evaluate("https://a.b@x.duckdns.org/", OURS)
        self.assertEqual(total(facts), 12 + 4 + 6)  # obfuscation 12; host: free hosting 4 + dynamic DNS 6, under the cap of 12
        capped = evaluate("https://a.b@0x7f000001/", OURS)  # two obfuscation facts, 12 + 10, capped at 15
        self.assertEqual(total(capped), 15)

    def test_hostile_input_never_raises(self):
        for url in ("", "http://", "https://[::1", "https://a@@b/", "x" * 5000, "https://%zz/", "http://[bad]/"):
            evaluate(url, OURS)
