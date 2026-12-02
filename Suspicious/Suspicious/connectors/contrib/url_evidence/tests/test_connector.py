from unittest import mock

from django.test import SimpleTestCase

from connectors.base import CatalogEntry
from connectors.contrib.url_evidence import connector as mod
from connectors.contrib.url_evidence.connector import URL_EVIDENCE, UrlEvidenceConnector

OURS = frozenset({"meridiangroup.com"})
ENTRY = CatalogEntry(URL_EVIDENCE, URL_EVIDENCE, ("url",))


def run(value, data_type="url", skipped=False):
    with mock.patch.object(mod, "company_domains", return_value=OURS), mock.patch.object(mod, "_skipped", return_value=skipped):
        return UrlEvidenceConnector({}).start(ENTRY, data_type, value)


class UrlEvidenceConnectorTest(SimpleTestCase):
    def test_manifest_and_catalog(self):
        m = UrlEvidenceConnector.manifest
        self.assertEqual((m.name, m.provides, m.enabled_by_default), ("url_evidence", "analysis", False))
        c = UrlEvidenceConnector({})
        self.assertEqual([e.name for e in c.catalog(data_type="url")], [URL_EVIDENCE])
        self.assertEqual(c.catalog(data_type="domain"), [])
        self.assertEqual(c.catalog(data_type="url")[0].weight, 0.1)

    def test_a_link_with_facts_is_recorded_as_info_never_a_vote(self):
        out = run("https://login.microsoft.com@evil.example.org/x")
        tax = out.finished.summary["taxonomies"][0]
        self.assertEqual((tax["level"], tax["value"]), ("info", "12"))
        full = out.finished.full["results"][0]
        self.assertEqual(full["mode"], "log")
        self.assertEqual(full["facts"][0]["key"], "userinfo_domain")

    def test_nothing_to_say_gives_no_report(self):
        self.assertIsNone(run("https://example.com/"))

    def test_other_types_empty_and_skipped_hosts_give_nothing(self):
        self.assertIsNone(run("https://a.b@evil.test/", data_type="domain"))
        self.assertIsNone(run("", ))
        self.assertIsNone(run("https://a.b@evil.test/", skipped=True))


class HostWithoutADomainTest(SimpleTestCase):
    """The skip helper of domain_intel skips a host with no registered domain; for URLs that must not hide an IP address."""

    def test_an_ip_address_host_is_judged_even_with_the_real_skip_helper(self):
        with mock.patch.object(mod, "company_domains", return_value=OURS):
            out = UrlEvidenceConnector({}).start(ENTRY, "url", "http://0x7f000001/a")
            plain = UrlEvidenceConnector({}).start(ENTRY, "url", "http://203.0.113.9/a")
        self.assertEqual(out.finished.full["results"][0]["facts"][0]["key"], "ip_host_disguised")
        self.assertEqual(plain.finished.full["results"][0]["facts"][0]["key"], "ip_host")
