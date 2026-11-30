from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.test import TestCase
from django.urls import reverse
from rest_framework.test import APIClient

from case_handler.models import Case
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

    def test_a_plain_user_cannot_manage_rules(self):
        c, _ = _client("Reporter")
        self.assertIn(c.get(self.list).status_code, (401, 403))
        self.assertIn(c.post(self.list, {"name": "x", "pattern": "y"}, format="json").status_code, (401, 403))


class HitsOnInvestigationsTest(TestCase):
    def test_rows_name_the_rules_and_the_detail_carries_the_excerpt(self):
        c, user = _client("CERT")
        case = Case.objects.create(description="", reporter=user)
        CaseWatchHit.objects.create(case=case, rule_name="Falcon", field="body", excerpt="about falcon")
        row = c.get(reverse("investigation-list")).json()["results"][0]
        self.assertEqual(row["watch_rules"], ["Falcon"])
        detail = c.get(reverse("investigation-details", args=[case.id])).json()
        self.assertEqual(detail["case_infos"]["watch_hits"], [{"rule": "Falcon", "field": "body", "excerpt": "about falcon"}])
