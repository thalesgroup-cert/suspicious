from django.test import SimpleTestCase, TestCase

from domain_process.models import Domain
from mail_feeder.job_handler.artifacts.artifacts import ArtifactJobLauncherService
from score_process.scoring.case_score_calculation import get_deny_listed_domains_set
from settings.allow_lists import is_watcher_denied, overrides_allow_list, watcher_denied_values, watcher_denies
from settings.models import WatcherMonitoredDomain


class WatcherDeniesTest(SimpleTestCase):
    def test_only_ratings_one_and_two_do_not_deny(self):
        for rating in (1, 2):
            self.assertFalse(watcher_denies({"legitimacy": rating}), rating)
        for rating in (3, 4, 5, 6):
            self.assertTrue(watcher_denies({"legitimacy": rating}), rating)

    def test_no_rating_still_denies(self):
        for payload in ({}, None, {"legitimacy": None}, {"legitimacy": "2"}, {"legitimacy": True}, "x"):
            self.assertTrue(watcher_denies(payload), payload)


class WatcherRatingEndToEndTest(TestCase):
    def setUp(self):
        self.rows = {}
        for name, payload in (("harmful.test", {"legitimacy": 5}), ("watching.test", {"legitimacy": 2}),
                              ("unknown.test", {"legitimacy": 1}), ("unrated.test", {})):
            domain = Domain.objects.create(value=name)
            WatcherMonitoredDomain.objects.create(domain=domain, raw_payload=payload)
            self.rows[name] = domain

    def test_deny_set(self):
        self.assertEqual(watcher_denied_values(), {"harmful.test", "unrated.test"})
        self.assertEqual(get_deny_listed_domains_set(), {"harmful.test", "unrated.test"})

    def test_per_domain_check_and_mail_artifact_path(self):
        svc = ArtifactJobLauncherService()
        for name, expected in (("harmful.test", True), ("watching.test", False), ("unknown.test", False), ("unrated.test", True)):
            self.assertIs(is_watcher_denied(self.rows[name]), expected, name)
            self.assertIs(svc._is_domain_deny_listed(self.rows[name]), expected, name)

    def test_a_watched_domain_is_still_never_allow_listed(self):
        self.assertTrue(overrides_allow_list(self.rows["watching.test"]))
