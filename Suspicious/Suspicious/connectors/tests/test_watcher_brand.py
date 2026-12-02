from unittest import mock

from django.core.cache import cache
from django.test import SimpleTestCase

from connectors.contrib.watcher import brand, sync


class WatcherBrandTest(SimpleTestCase):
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
