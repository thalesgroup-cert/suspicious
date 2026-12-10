"""An update of a TheHive alert keeps the tags an analyst added: only the tags Suspicious owns are written.

Found reading the code after tags went missing: both update paths PATCHed the complete tag list they wanted, and TheHive
replaces the list, so an analyst's tag (or the challenge flow's ``challenge`` and ``mail``) vanished on the next update."""
from unittest.mock import MagicMock, patch

import requests
from django.contrib.auth import get_user_model  # noqa: F401  (the campaign helpers create users)
from django.core.cache import cache
from django.test import SimpleTestCase, TestCase

from case_handler.models import Campaign, Result
from connectors.contrib.thehive import phishing as ph
from connectors.contrib.thehive.campaign_sync import sync_campaign
from connectors.contrib.thehive.tests.test_campaign_sync import FakeHive, FakeStore, S, _member

P = "connectors.contrib.thehive.phishing"
ANALYST = ["TLP:AMBER", "investigated-by-sam", "customer-x"]


# --- the push button ------------------------------------------------------------------------------------------------------
def ticket(result="Dangerous"):
    return {"title": "Phish", "verdict": {"severity": 4, "result": result}}


def a_case(alert_id="", number=351):
    case = MagicMock()
    case.id, case.thehive_alert_id = number, alert_id
    return case


class PushTest(SimpleTestCase):
    def push(self, existing_tags, alert_id="~77", result="Dangerous", pushed_by="sam"):
        with patch(f"{P}._ticket_description", return_value="d"), patch(f"{P}._ticket_alert_observables", return_value=[]), \
             patch(f"{P}.add_observables_to_item"), patch(f"{P}.get_alert_tags", return_value=existing_tags), \
             patch(f"{P}.update_alert") as update:
            ph.push_ticket(a_case(alert_id), ticket(result), url="https://hive", key="k", pushed_by=pushed_by)
        return update

    def test_an_update_keeps_the_analysts_tags_and_replaces_only_its_own(self):
        existing = ["suspicious", "suspicious:case:351", "safe", "suspicious:pushed-by:ann", *ANALYST]
        update = self.push(existing, result="Dangerous", pushed_by="sam")
        sent = update.call_args.args[1]["tags"]
        self.assertEqual(sent[:3], ANALYST)  # theirs first, untouched, in order
        self.assertEqual(sorted(sent[3:]), sorted(["suspicious", "suspicious:case:351", "dangerous", "suspicious:pushed-by:sam"]))
        self.assertNotIn("safe", sent)
        self.assertNotIn("suspicious:pushed-by:ann", sent)

    def test_a_challenge_alert_keeps_its_challenge_and_mail_tags_when_pushed(self):
        update = self.push(["challenge", "mail", "suspicious", "suspicious:case:351"])
        sent = update.call_args.args[1]["tags"]
        self.assertIn("challenge", sent)
        self.assertIn("mail", sent)
        self.assertEqual(len(sent), len(set(sent)))

    def test_nothing_is_written_twice(self):
        sent = self.push(["suspicious", "suspicious:case:351", "dangerous"], result="Dangerous").call_args.args[1]["tags"]
        self.assertEqual(sorted(sent), sorted(set(sent)))

    def test_when_the_tags_cannot_be_read_they_are_not_written_and_the_rest_still_is(self):
        fields = self.push(None).call_args.args[1]
        self.assertNotIn("tags", fields)
        self.assertEqual((fields["title"], fields["severity"]), ("Phish", 4))

    def test_the_first_push_still_creates_the_alert_with_exactly_its_own_tags(self):
        with patch(f"{P}._ticket_description", return_value="d"), patch(f"{P}._ticket_alert_observables", return_value=[]), \
             patch(f"{P}.add_observables_to_item"), patch(f"{P}.get_alert_tags") as read, \
             patch(f"{P}.create_new_alert", return_value={"_id": "~1"}) as create:
            ph.push_ticket(a_case(""), ticket(), url="https://hive", key="k", pushed_by="sam")
        read.assert_not_called()
        self.assertEqual(create.call_args.args[9], ["suspicious", "suspicious:case:351", "dangerous", "suspicious:pushed-by:sam"])

    def test_the_words_treated_as_ours_are_exactly_the_verdict_words(self):
        self.assertEqual(ph.RESULT_TAGS, {r.value.lower() for r in Result})


class MergeAndReadTest(SimpleTestCase):
    def setUp(self):
        patcher = patch(f"{P}._certificate_path", return_value=True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_merge(self):
        ours = ["suspicious", "suspicious:case:1", "dangerous"]
        self.assertEqual(ph.merge_tags([], ours), ours)
        self.assertEqual(ph.merge_tags(["a", "b"], ours), ["a", "b", *ours])
        self.assertEqual(ph.merge_tags(["suspicious:verdict:x", "a"], ours), ["a", *ours])
        self.assertIsNone(ph.merge_tags(None, ours))

    def test_reading_the_tags(self):
        def respond(payload=None, error=None):
            response = MagicMock()
            response.json.return_value = payload
            return patch(f"{P}._thehive_request", side_effect=error) if error else patch(f"{P}._thehive_request", return_value=response)
        with respond({"tags": ["a", "b"]}):
            self.assertEqual(ph.get_alert_tags("~1", "https://hive", "k"), ["a", "b"])
        with respond({"tags": ["a", 3, None, "b"]}):
            self.assertEqual(ph.get_alert_tags("~1", "https://hive", "k"), ["a", "b"])
        for bad in ({"tags": "x"}, {}, [], None):
            with self.subTest(bad=bad), respond(bad):
                self.assertIsNone(ph.get_alert_tags("~1", "https://hive", "k"))
        with respond(error=requests.exceptions.ConnectionError("down")):
            self.assertIsNone(ph.get_alert_tags("~1", "https://hive", "k"))
        with respond(error=OSError("Could not find a suitable TLS CA certificate bundle")):
            self.assertIsNone(ph.get_alert_tags("~1", "https://hive", "k"))
        import pybreaker
        with respond(error=pybreaker.CircuitBreakerError()):
            self.assertIsNone(ph.get_alert_tags("~1", "https://hive", "k"))

    def test_it_asks_for_the_alert_not_the_case(self):
        response = MagicMock()
        response.json.return_value = {"tags": []}
        with patch(f"{P}._thehive_request", return_value=response) as request:
            ph.get_alert_tags("~9", "https://hive", "k")
        self.assertEqual((request.call_args.args[0], request.call_args.args[1]), ("GET", "https://hive/api/v1/alert/~9"))


# --- the campaign alert ---------------------------------------------------------------------------------------------------
class TagHive(FakeHive):
    """FakeHive that stores tags and records each PATCH; ``patch_alert`` replaces fields like TheHive does."""

    def __init__(self):
        super().__init__()
        self.patches = []

    def create_alert(self, content):
        alert = super().create_alert(content)
        alert["tags"] = list(content.tags)
        return alert

    def patch_alert(self, aid, fields):
        self.patches.append(dict(fields))
        super().patch_alert(aid, fields)


class CampaignTagsTest(TestCase):
    def setUp(self):
        self.hive = TagHive()
        self.campaign = Campaign.objects.create(title="Verify payroll")
        self.materials = {}
        cache.clear()

    def add(self, n):
        case, material = _member(self.campaign, n)
        self.materials[case.fileOrMail.mail.mail_id] = material

    def sync(self):
        with patch(f"{S}.fetch_mail_material", side_effect=lambda client, mail_id, *_: self.materials[mail_id]):
            return sync_campaign(self.campaign, self.hive, store=FakeStore(), ui_base="https://sus.example", own_domains=("meridian.example",))

    def created_then_joined(self, analyst_tags):
        self.add(1)
        self.assertEqual(self.sync(), "created")
        alert_id = self.campaign.refresh_from_db() or self.campaign.external_refs["thehive"]
        base = list(self.hive.alerts[alert_id]["tags"])
        self.hive.alerts[alert_id]["tags"] = base + analyst_tags  # what an analyst did in TheHive
        self.add(2)
        self.assertEqual(self.sync(), "updated")
        return alert_id, base

    def test_a_mail_joining_the_campaign_keeps_the_analysts_tags(self):
        alert_id, base = self.created_then_joined(list(ANALYST))
        tags = self.hive.alerts[alert_id]["tags"]
        for tag in (*base, *ANALYST):
            self.assertIn(tag, tags)
        self.assertEqual(len(tags), len(set(tags)))

    def test_the_tags_are_not_sent_at_all_when_none_is_missing(self):
        self.created_then_joined(list(ANALYST))
        self.assertNotIn("tags", self.hive.patches[-1])

    def test_a_missing_base_tag_is_added_without_removing_anything(self):
        self.add(1)
        self.sync()
        self.campaign.refresh_from_db()
        alert_id = self.campaign.external_refs["thehive"]
        self.hive.alerts[alert_id]["tags"] = ["customer-x", "campaign"]  # an alert from an older release, plus an analyst tag
        self.add(2)
        self.sync()
        tags = self.hive.alerts[alert_id]["tags"]
        self.assertEqual(tags[:2], ["customer-x", "campaign"])
        self.assertIn(self.campaign.ref, tags)
        self.assertIn("phishing", tags)

    def test_the_description_title_and_severity_are_still_refreshed(self):
        self.created_then_joined(list(ANALYST))
        self.assertTrue({"title", "description", "severity"} <= set(self.hive.patches[-1]))

    def test_an_alert_that_shows_no_tags_gets_none_written(self):
        self.add(1)
        self.sync()
        self.campaign.refresh_from_db()
        alert_id = self.campaign.external_refs["thehive"]
        del self.hive.alerts[alert_id]["tags"]
        self.add(2)
        self.sync()
        self.assertNotIn("tags", self.hive.patches[-1])
