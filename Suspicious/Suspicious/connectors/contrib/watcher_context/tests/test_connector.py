from django.core.cache import cache
from django.test import TestCase

from connectors.base import CatalogEntry
from connectors.contrib.watcher import threats
from connectors.contrib.watcher_context.connector import WATCHER_CONTEXT, WatcherContextConnector, facts_for
from domain_process.models import Domain
from settings.models import WatcherLegitDomain, WatcherMonitoredDomain

ENTRY = CatalogEntry(WATCHER_CONTEXT, WATCHER_CONTEXT, ("url", "domain", "mail"))


def run(data_type, value):
    return WatcherContextConnector({}).start(ENTRY, data_type, value)


def facts(out):
    return out.finished.full["results"][0]["facts"]


class WatcherContextTest(TestCase):
    def setUp(self):
        cache.delete(threats.CACHE_KEY)
        WatcherMonitoredDomain.objects.create(
            domain=Domain.objects.create(value="rated-two.test"), watcher_id=1,
            raw_payload={"legitimacy": 2, "registrar": "Reg Inc", "domain_created_at": "2026-11-20", "takedown_request": False, "ip": None})
        WatcherMonitoredDomain.objects.create(domain=Domain.objects.create(value="rated-five.test"), watcher_id=2, raw_payload={"legitimacy": 5, "takedown_request": True})
        WatcherMonitoredDomain.objects.create(domain=Domain.objects.create(value="unrated.test"), watcher_id=3, raw_payload={})
        WatcherLegitDomain.objects.create(domain=Domain.objects.create(value="ours.test"), watcher_id=4)

    def test_manifest_and_catalog(self):
        m = WatcherContextConnector.manifest
        self.assertEqual((m.name, m.provides, m.enabled_by_default), ("watcher_context", "analysis", False))
        self.assertEqual([e.name for e in WatcherContextConnector({}).catalog(data_type="mail")], [WATCHER_CONTEXT])
        self.assertEqual(WatcherContextConnector({}).catalog(data_type="file"), [])

    def test_a_monitored_domain_shows_its_rating_and_details_and_never_votes(self):
        out = run("url", "https://login.rated-two.test/x")
        tax = out.finished.summary["taxonomies"][0]
        self.assertEqual(tax["level"], "info")
        [f] = facts(out)
        self.assertEqual((f["kind"], f["rating"], f["rating_label"]), ("monitored", 2, "Suspicious, not harmful"))
        self.assertEqual(f["details"], {"registrar": "Reg Inc", "domain_created_at": "2026-11-20"})  # empty and false values are left out

    def test_every_rating_is_info_even_malicious(self):
        for host in ("rated-five.test", "unrated.test"):
            self.assertEqual(run("domain", host).finished.summary["taxonomies"][0]["level"], "info")
        self.assertEqual(facts(run("domain", "rated-five.test"))[0]["details"], {"takedown_request": True})
        self.assertEqual(facts(run("domain", "unrated.test"))[0]["rating_label"], "Not rated")

    def test_a_legitimate_domain_and_the_sender_of_a_mail(self):
        self.assertEqual(facts(run("domain", "ours.test"))[0]["kind"], "legitimate")
        self.assertEqual(facts(run("mail", "boss@rated-five.test"))[0]["domain"], "rated-five.test")

    def test_a_confirmed_detection_is_shown_and_a_false_positive_is_not_kept(self):
        threats.store([
            {"domain_name": "meridlangroup.test", "status": "confirmed", "source": "dnstwist", "corporate_dns": "meridiangroup.test"},
            {"domain_name": "partner-support.test", "status": "false_positive", "source": "certstream_keyword"},
            {"domain_name": "pending.test", "status": "pending"},
        ])
        [f] = facts(run("url", "http://meridlangroup.test/login"))
        self.assertEqual((f["kind"], f["status"], f["corporate"]), ("detection", "confirmed", "meridiangroup.test"))
        self.assertIsNone(run("url", "http://partner-support.test/"))
        self.assertIsNone(run("url", "http://pending.test/"))

    def test_the_same_domain_can_be_several_things(self):
        threats.store([{"domain_name": "rated-two.test", "status": "suspected", "source": "dnstwist"}])
        self.assertEqual(sorted(f["kind"] for f in facts_for("rated-two.test")), ["detection", "monitored"])
        self.assertIn("monitored, rated 2", run("domain", "rated-two.test").finished.summary["taxonomies"][0]["value"])

    def test_an_unknown_domain_or_a_bad_input_gives_no_report(self):
        for t, v in (("url", "https://unknown.test/"), ("url", ""), ("domain", ""), ("mail", "no-at-sign"), ("url", None)):
            self.assertIsNone(run(t, v), (t, v))

    def test_health(self):
        self.assertTrue(WatcherContextConnector({}).health_check().ok)
        WatcherMonitoredDomain.objects.all().delete()
        WatcherLegitDomain.objects.all().delete()
        self.assertFalse(WatcherContextConnector({}).health_check().ok)
