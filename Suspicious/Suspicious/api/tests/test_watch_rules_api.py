from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.test import TestCase
from django.urls import reverse
from rest_framework.test import APIClient

from case_handler.models import Case
from connectors.contrib.pattern_watch.tests.test_pattern_watch import _case
from settings.models import CaseWatchHit, ListChangeLog, WatchRule

User = get_user_model()


def _client(group):
    u = User.objects.create_user(f"u_{group}", password="p")
    u.groups.add(Group.objects.get_or_create(name=group)[0])
    c = APIClient()
    c.force_authenticate(u)
    return c, u


class WatchRulesApiTest(TestCase):
    def setUp(self):
        self.c, self.user = _client("CERT")
        self.list = reverse("settings-watch-rules")

    def _create(self, **over):
        return self.c.post(self.list, {"name": "Falcon", "pattern": "falcon", **over}, format="json")

    def test_create_list_update_delete_and_audit(self):
        r = self._create(fields=["subject", "body"])
        self.assertEqual(r.status_code, 201, r.content)
        rid = r.json()["id"]
        self.assertEqual(r.json()["added_by"], self.user.username)
        self.assertEqual(self.c.get(self.list).json()["results"][0]["name"], "Falcon")
        detail = reverse("settings-watch-rule", args=[rid])
        self.assertEqual(self.c.patch(detail, {"enabled": False}, format="json").json()["enabled"], False)
        self.assertEqual(self.c.delete(detail).status_code, 204)
        log = list(ListChangeLog.objects.filter(section="watch_rules").order_by("id").values_list("action", "value"))
        self.assertEqual(log, [("added", "Falcon"), ("changed", "Falcon (off)"), ("removed", "Falcon")])

    def test_bad_rules_are_refused(self):
        for over in ({"pattern": ""}, {"pattern": "(a+)+", "is_regex": True}, {"pattern": "(", "is_regex": True},
                     {"fields": ["colour"]}):
            with self.subTest(over=over):
                self.assertEqual(self._create(**over).status_code, 400)
        self.assertEqual(WatchRule.objects.count(), 0)

    def test_the_name_is_unique(self):
        self._create()
        self.assertEqual(self._create().status_code, 400)

    def test_a_patch_is_validated_against_the_stored_rule(self):
        rid = self._create().json()["id"]
        r = self.c.patch(reverse("settings-watch-rule", args=[rid]), {"is_regex": True, "pattern": "(a+)+"}, format="json")
        self.assertEqual(r.status_code, 400)

    def test_grouped_conditions_are_stored_and_returned(self):
        r = self._create(conditions={"join": "all", "more": [{"pattern": "wire", "fields": ["body"]}]})
        self.assertEqual(r.status_code, 201, r.content)
        self.assertEqual(r.json()["conditions"],
                         {"join": "all", "more": [{"pattern": "wire", "is_regex": False, "fields": ["body"]}]})
        self.assertEqual(self._create(name="Plain").json()["conditions"], {})

    def test_bad_conditions_are_refused(self):
        ok = {"pattern": "wire"}
        for bad in ([ok], {"join": "maybe", "more": [ok]}, {"join": "all", "more": "wire"}, {"join": "all", "more": ["wire"]},
                    {"join": "all", "more": [{"pattern": ""}]}, {"join": "all", "more": [{"pattern": "a", "fields": ["colour"]}]},
                    {"join": "all", "more": [{"pattern": "a", "fields": "body"}]}, {"join": "all", "more": [{"pattern": 7}]},
                    {"join": "any", "more": [{"pattern": "(a+)+", "is_regex": True}]}, {"join": "all", "more": [ok] * 10}):
            with self.subTest(bad=bad):
                r = self._create(conditions=bad)
                self.assertEqual(r.status_code, 400, r.content)
                self.assertIn("conditions", r.json())
        self.assertEqual(WatchRule.objects.count(), 0)

    def test_the_list_counts_each_rules_hits(self):
        rid = self._create().json()["id"]
        self._create(name="Quiet")
        for _ in range(2):
            case = Case.objects.create(description="", reporter=self.user)
            CaseWatchHit.objects.create(case=case, rule_id=rid, rule_name="Falcon", field="body", excerpt="x")
        rows = {r["name"]: r for r in self.c.get(self.list).json()["results"]}
        self.assertEqual((rows["Falcon"]["hit_count"], rows["Quiet"]["hit_count"]), (2, 0))
        self.assertIsNotNone(rows["Falcon"]["last_hit"])
        self.assertIsNone(rows["Quiet"]["last_hit"])

    def test_a_plain_user_cannot_manage_rules(self):
        c, _ = _client("Reporter")
        self.assertIn(c.get(self.list).status_code, (401, 403))
        self.assertIn(c.post(self.list, {"name": "x", "pattern": "y"}, format="json").status_code, (401, 403))


class TryRuleApiTest(TestCase):
    def setUp(self):
        self.c, _ = _client("CERT")
        _, reporter = _client("Reporter")
        self.case = _case(reporter, subject="Invoice", body="please wire the money")
        self.url = reverse("settings-watch-rule-test")

    def _try(self, **over):
        return self.c.post(self.url, {"pattern": "wire", "case_id": self.case.id, **over}, format="json")

    def test_it_says_what_matched_and_writes_nothing(self):
        self.assertEqual(self._try().json(), {"matched": True, "field": "body", "excerpt": "please wire the money"})
        miss = self._try(conditions={"join": "all", "more": [{"pattern": "zzz"}]})
        self.assertEqual(miss.json(), {"matched": False, "field": None, "excerpt": None})
        self.assertEqual((WatchRule.objects.count(), CaseWatchHit.objects.count()), (0, 0))

    def test_bad_requests(self):
        self.assertEqual(self._try(pattern="(", is_regex=True).status_code, 400)
        self.assertEqual(self._try(case_id="x").status_code, 400)
        self.assertEqual(self._try(case_id=self.case.id + 999).status_code, 404)

    def test_a_plain_user_cannot_try_rules(self):
        c, _ = _client("Visitor")
        r = c.post(self.url, {"pattern": "wire", "case_id": self.case.id}, format="json")
        self.assertIn(r.status_code, (401, 403))


class HitsOnInvestigationsTest(TestCase):
    def test_rows_name_the_rules_and_the_detail_carries_the_excerpt(self):
        c, user = _client("CERT")
        case = Case.objects.create(description="", reporter=user)
        CaseWatchHit.objects.create(case=case, rule_name="Falcon", field="body", excerpt="about falcon")
        row = c.get(reverse("investigation-list")).json()["results"][0]
        self.assertEqual(row["watch_rules"], ["Falcon"])
        detail = c.get(reverse("investigation-details", args=[case.id])).json()
        self.assertEqual(detail["case_infos"]["watch_hits"], [{"rule": "Falcon", "field": "body", "excerpt": "about falcon"}])
