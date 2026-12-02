from unittest import mock

from django.core.cache import cache
from django.test import TestCase

from connectors.contrib.watcher import brand, sync


class WatcherBrandTest(TestCase):
    def setUp(self):
        cache.delete(brand.CACHE_KEY)

    def test_empty_before_the_first_sync(self):
        self.assertEqual(brand.watcher_brand(), (frozenset(), frozenset()))

    def test_keeps_clean_keywords_and_corporate_domains(self):
        counts = brand.store(
            [{"name": "Meridian"}, {"name": "ibm"}, {"name": "two words"}, {"name": " meridian "}, {"name": ""}, "junk", {"name": "payroll-portal"}],
            [{"domain_name": "https://www.Meridiangroup.com/x"}, {"domain_name": "meridiangroup.com"}, {"domain_name": ""}, None],
        )
        self.assertEqual(counts, (2, 1))
        keywords, domains = brand.watcher_brand()
        self.assertEqual(keywords, {"meridian", "payroll-portal"})
        self.assertEqual(domains, {"meridiangroup.com"})

    def test_sync_asks_watcher_for_both_lists_and_keeps_them(self):
        client = mock.Mock()
        client.get_sites.return_value = []
        client.get_legitimates.return_value = []
        client.get_keywords.return_value = [{"name": "meridian"}]
        client.get_corporate_dns.return_value = [{"domain_name": "meridiangroup.com"}]
        with mock.patch.object(sync, "get_watcher_config", return_value=object()), mock.patch.object(sync, "WatcherClient", return_value=client):
            sync.run_watcher_sync()
        self.assertEqual(brand.watcher_brand(), (frozenset({"meridian"}), frozenset({"meridiangroup.com"})))

    def test_a_failing_brand_fetch_does_not_stop_the_sync(self):
        import requests

        client = mock.Mock()
        client.get_sites.return_value = []
        client.get_legitimates.return_value = []
        client.get_keywords.side_effect = requests.ConnectionError("down")
        with mock.patch.object(sync, "get_watcher_config", return_value=object()), mock.patch.object(sync, "WatcherClient", return_value=client):
            sync.run_watcher_sync()  # must not raise
        self.assertEqual(brand.watcher_brand(), (frozenset(), frozenset()))


class WatcherThreatsTest(TestCase):
    def setUp(self):
        from connectors.contrib.watcher import threats

        self.threats = threats
        cache.delete(threats.CACHE_KEY)

    def test_only_confirmed_and_suspected_are_kept(self):
        n = self.threats.store([
            {"domain_name": "A.Test.", "status": "confirmed", "source": "dnstwist", "corporate_dns": "ours.test"},
            {"domain_name": "b.test", "status": "suspected", "corporate_keyword": "ours"},
            {"domain_name": "c.test", "status": "pending"}, {"domain_name": "d.test", "status": "false_positive"},
            {"domain_name": "", "status": "confirmed"}, "junk"])
        self.assertEqual(n, 2)
        self.assertEqual(self.threats.detection("a.test")["corporate"], "ours.test")
        self.assertEqual(self.threats.detection("b.test")["corporate"], "ours")
        self.assertIsNone(self.threats.detection("c.test"))
        self.assertEqual(self.threats.store([{"domain_name": "adopted.test", "status": "confirmed", "legitimate": True},
                                             {"domain_name": "kept.test", "status": "confirmed", "legitimate": False, "monitored": True}]), 1)
        self.assertIsNone(self.threats.detection("adopted.test"))
        self.assertEqual(self.threats.detection("kept.test")["status"], "confirmed")
        self.assertIsNone(self.threats.detection("nope.test"))

    def test_sync_asks_for_the_two_statuses_and_keeps_them(self):
        client = mock.Mock()
        client.get_sites.return_value = []
        client.get_legitimates.return_value = []
        client.get_keywords.return_value = []
        client.get_corporate_dns.return_value = []
        client.get_threats.side_effect = lambda status: [{"domain_name": f"{status}.test", "status": status, "source": "dnstwist"}]
        with mock.patch.object(sync, "get_watcher_config", return_value=object()), mock.patch.object(sync, "WatcherClient", return_value=client):
            sync.run_watcher_sync()
        self.assertEqual([c.args[0] for c in client.get_threats.call_args_list], ["confirmed", "suspected"])
        self.assertEqual(self.threats.detection("confirmed.test")["status"], "confirmed")
        self.assertEqual(self.threats.detection("suspected.test")["status"], "suspected")
