"""The "About this domain" endpoint: sentences for everyone, details for analysts, nothing unless both connectors are on."""
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.core.cache import cache
from django.test import TestCase
from django.urls import reverse
from rest_framework.test import APIClient

from api.tests.test_url_ondemand import _build_case_with_mail_url, _build_case_with_non_file_ioc, _make_url
from connectors.contrib.watcher import threats
from connectors.models import ConnectorState
from domain_process.models import Domain
from settings.models import WatcherLegitDomain, WatcherMonitoredDomain

User = get_user_model()


def _user(name, groups=()):
    user = User.objects.create_user(username=name, password="pw-12345")
    for g in groups:
        user.groups.add(Group.objects.get_or_create(name=g)[0])
    return user


class AboutDomainsTest(TestCase):
    def setUp(self):
        cache.delete(threats.CACHE_KEY)
        for name in ("watcher", "watcher_context"):
            ConnectorState.objects.update_or_create(name=name, defaults={"enabled": True})
        WatcherMonitoredDomain.objects.create(
            domain=Domain.objects.create(value="rated-five.test"), watcher_id=1,
            raw_payload={"legitimacy": 5, "registrar": "Reg Inc", "takedown_request": True, "udrp_status": "pending"})
        WatcherMonitoredDomain.objects.create(domain=Domain.objects.create(value="rated-two.test"), watcher_id=2, raw_payload={"legitimacy": 2})
        WatcherLegitDomain.objects.create(domain=Domain.objects.create(value="ours.test"), watcher_id=3)
        threats.store([{"domain_name": "lookalike.test", "status": "confirmed", "source": "dnstwist", "corporate_dns": "ours.test"}])
        self.reporter = _user("ad_reporter")
        self.other = _user("ad_other")
        self.analyst = _user("ad_cert", groups=["CERT"])
        self.case = _build_case_with_non_file_ioc(self.reporter, _make_url("https://login.rated-five.test/x"))
        self.client = APIClient()

    def get(self, user, case=None):
        self.client.force_authenticate(user)
        return self.client.get(reverse("submission-about-domains", args=[(case or self.case).pk]))

    def test_a_reporter_gets_sentences_and_no_details(self):
        body = self.get(self.reporter).data
        self.assertEqual((body["enabled"], body["elevated"]), (True, False))
        [row] = body["domains"]
        self.assertEqual(row["domain"], "login.rated-five.test")
        self.assertEqual(row["lines"], ["Our security team has flagged this domain as suspicious."])
        self.assertNotIn("details", row)
        text = str(body)
        for secret in ("Reg Inc", "takedown", "udrp", "pending", "Malicious", "rating"):
            self.assertNotIn(secret, text)

    def test_an_analyst_gets_the_details_too(self):
        body = self.get(self.analyst).data
        self.assertTrue(body["elevated"])
        [row] = body["domains"]
        [fact] = row["details"]
        self.assertEqual((fact["kind"], fact["rating"], fact["rating_label"]), ("monitored", 5, "Malicious (registered)"))
        self.assertEqual(fact["details"]["registrar"], "Reg Inc")
        self.assertTrue(fact["details"]["takedown_request"])
        self.assertEqual(row["lines"], ["Our security team has flagged this domain as suspicious."])

    def test_another_reporter_cannot_open_it(self):
        self.assertEqual(self.get(self.other).status_code, 404)

    def test_each_kind_has_its_sentence(self):
        for url, line in (("https://rated-two.test/", "Our security team is keeping an eye on this domain."),
                          ("https://www.ours.test/hr", "This is one of our organisation's own domains."),
                          ("http://lookalike.test/a", "This domain looks like one of ours. Our security monitoring has flagged it as a possible imitation.")):
            case = _build_case_with_non_file_ioc(self.reporter, _make_url(url))
            self.assertEqual(self.get(self.reporter, case).data["domains"][0]["lines"], [line], url)

    def test_the_detection_target_is_for_analysts_only(self):
        case = _build_case_with_non_file_ioc(self.reporter, _make_url("http://lookalike.test/a"))
        self.assertNotIn("ours.test", str(self.get(self.reporter, case).data))
        self.assertEqual(self.get(self.analyst, case).data["domains"][0]["details"][0]["corporate"], "ours.test")

    def test_unknown_domains_are_left_out(self):
        case = _build_case_with_non_file_ioc(self.reporter, _make_url("https://unknown.test/"))
        self.assertEqual(self.get(self.reporter, case).data["domains"], [])

    def test_nothing_unless_both_connectors_are_enabled(self):
        for off in ("watcher", "watcher_context"):
            ConnectorState.objects.filter(name=off).update(enabled=False)
            body = self.get(self.analyst).data
            self.assertEqual(body, {"enabled": False, "elevated": False, "domains": [], "indicators": []}, off)
            ConnectorState.objects.filter(name=off).update(enabled=True)

    def test_anonymous_is_refused(self):
        self.client.force_authenticate(None)
        self.assertIn(self.client.get(reverse("submission-about-domains", args=[self.case.pk])).status_code, (401, 403))


class IndicatorsTest(AboutDomainsTest):
    """``indicators``: every host of the case (link, domain found in the mail, sender) with its sources, for the Watcher tab."""

    def _mail_case(self, url, sender="Boss <boss@ours.test>"):
        case = _build_case_with_mail_url(self.reporter, _make_url(url))
        mail = case.fileOrMail.mail
        mail.mail_from = sender
        mail.save(update_fields=["mail_from"])
        from mail_feeder.models import ArtifactIsDomain, MailArtifact

        artifact = MailArtifact.objects.create(mail=mail, artifact_type="DOMAIN")
        link = ArtifactIsDomain.objects.create(domain=Domain.objects.get_or_create(value="rated-two.test")[0], artifact=artifact)
        artifact.artifactIsDomain = link
        artifact.save(update_fields=["artifactIsDomain"])
        return case

    def test_the_sender_domain_and_a_domain_artifact_are_indicators_with_their_sources(self):
        case = self._mail_case("https://login.rated-five.test/x")
        body = self.get(self.analyst, case).data
        by = {i["domain"]: i for i in body["indicators"]}
        self.assertEqual(set(by), {"login.rated-five.test", "ours.test", "rated-two.test"})
        self.assertEqual(by["ours.test"]["sources"], [{"kind": "sender", "value": "boss@ours.test"}])
        self.assertEqual(by["rated-two.test"]["sources"], [{"kind": "domain", "value": "rated-two.test"}])
        self.assertEqual(by["login.rated-five.test"]["sources"][0]["kind"], "url")
        self.assertEqual(by["ours.test"]["lines"], ["This is one of our organisation's own domains."])
        self.assertEqual(by["rated-two.test"]["details"][0]["rating"], 2)

    def test_a_reporter_gets_the_same_indicators_without_details(self):
        case = self._mail_case("https://login.rated-five.test/x")
        body = self.get(self.reporter, case).data
        self.assertEqual(len(body["indicators"]), 3)
        self.assertTrue(all("details" not in i for i in body["indicators"]))
        self.assertNotIn("Reg Inc", str(body))

    def test_domains_keep_only_the_hosts_of_links_and_unknown_hosts_are_left_out(self):
        case = self._mail_case("https://unknown.test/x", sender="x@unknown.test")
        body = self.get(self.analyst, case).data
        self.assertEqual([d["domain"] for d in body["domains"]], [])  # no known host among the links
        self.assertEqual([i["domain"] for i in body["indicators"]], ["rated-two.test"])

    def test_a_sender_in_plain_form_and_a_missing_sender_are_handled(self):
        case = self._mail_case("https://rated-two.test/x", sender="boss@ours.test")
        self.assertIn("ours.test", [i["domain"] for i in self.get(self.reporter, case).data["indicators"]])
        case = self._mail_case("https://rated-two.test/x", sender="")
        self.assertEqual(self.get(self.reporter, case).status_code, 200)
