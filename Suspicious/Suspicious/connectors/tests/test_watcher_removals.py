from unittest import mock

import requests
from django.test import TestCase

from connectors.contrib.watcher import sync
from domain_process.models import Domain
from settings.models import WatcherLegitDomain, WatcherMonitoredDomain


def site(pk, name):
    return {"id": pk, "domain_name": name, "legitimacy": 5}


class WatcherRemovalsTest(TestCase):
    def run_sync(self, sites, legits):
        client = mock.Mock()
        client.get_sites.return_value = sites
        client.get_legitimates.return_value = legits
        client.get_keywords.return_value = []
        client.get_corporate_dns.return_value = []
        with mock.patch.object(sync, "get_watcher_config", return_value=object()), mock.patch.object(sync, "WatcherClient", return_value=client):
            sync.run_watcher_sync()

    def values(self, model):
        return sorted(model.objects.values_list("domain__value", flat=True))

    def test_a_domain_removed_in_watcher_is_removed_here(self):
        self.run_sync([site(1, "bad-one.test"), site(2, "bad-two.test")], [{"id": 7, "domain_name": "ours.test"}, {"id": 8, "domain_name": "ours2.test"}])
        self.assertEqual(self.values(WatcherMonitoredDomain), ["bad-one.test", "bad-two.test"])
        self.run_sync([site(2, "bad-two.test")], [{"id": 8, "domain_name": "ours2.test"}])
        self.assertEqual(self.values(WatcherMonitoredDomain), ["bad-two.test"])
        self.assertEqual(self.values(WatcherLegitDomain), ["ours2.test"])
        self.assertTrue(Domain.objects.filter(value="bad-one.test").exists())  # the domain itself is kept

    def test_rows_added_by_hand_are_kept(self):
        mine = Domain.objects.create(value="by-hand.test")
        WatcherMonitoredDomain.objects.create(domain=mine)  # no watcher_id
        self.run_sync([site(1, "bad.test")], [{"id": 7, "domain_name": "ours.test"}])
        self.assertEqual(self.values(WatcherMonitoredDomain), ["bad.test", "by-hand.test"])

    def test_an_empty_answer_clears_nothing(self):
        self.run_sync([site(1, "bad.test")], [{"id": 7, "domain_name": "ours.test"}])
        self.run_sync([], [])
        self.assertEqual(self.values(WatcherMonitoredDomain), ["bad.test"])
        self.assertEqual(self.values(WatcherLegitDomain), ["ours.test"])

    def test_a_failed_fetch_clears_nothing(self):
        self.run_sync([site(1, "bad.test")], [{"id": 7, "domain_name": "ours.test"}])
        client = mock.Mock()
        client.get_sites.side_effect = requests.ConnectionError("down")
        with mock.patch.object(sync, "get_watcher_config", return_value=object()), mock.patch.object(sync, "WatcherClient", return_value=client):
            sync.run_watcher_sync()
        self.assertEqual(self.values(WatcherMonitoredDomain), ["bad.test"])
        client = mock.Mock()
        client.get_sites.return_value = [site(1, "bad.test")]
        client.get_legitimates.side_effect = requests.ConnectionError("down")
        with mock.patch.object(sync, "get_watcher_config", return_value=object()), mock.patch.object(sync, "WatcherClient", return_value=client):
            sync.run_watcher_sync()
        self.assertEqual(self.values(WatcherLegitDomain), ["ours.test"])

    def test_a_domain_deleted_and_added_again_gets_its_new_id(self):
        self.run_sync([site(1, "again.test")], [{"id": 7, "domain_name": "ours.test"}])
        self.run_sync([site(9, "again.test")], [{"id": 12, "domain_name": "ours.test"}])
        self.assertEqual(list(WatcherMonitoredDomain.objects.values_list("watcher_id", flat=True)), [9])
        self.assertEqual(list(WatcherLegitDomain.objects.values_list("watcher_id", flat=True)), [12])
