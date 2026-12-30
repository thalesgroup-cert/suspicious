"""Rules written in the web interface: who may, what is saved, and that the check uses them."""
import time
from unittest import mock

from django.contrib.auth.models import User
from django.core.cache import cache
from django.test import TestCase, override_settings
from django.urls import reverse
from rest_framework.test import APIClient

from api.tests.test_ciso_submission_scope import CisoSubmissionScopeBase, _user
from profiles.roles import sync_role_permissions
from workflows.material import from_bytes
from workflows.models import YaraRule, YaraRuleChange
from workflows.yara_scan import load

RULE = 'rule marker { strings: $a = "zebra-marker" condition: $a }'


def web_sources():
    return [name for name, _ in load()[0] if name.startswith("web/")]


@override_settings(ROOT_URLCONF="suspicious.urls")
class YaraRuleApiTests(TestCase):
    def setUp(self):
        cache.clear()
        sync_role_permissions()
        self.client = APIClient()
        self.client.force_authenticate(_user("yara_cert", groups=["CERT"]))

    def make(self, name="mine", text=RULE, **more):
        return self.client.post(reverse("yara-rules"), {"name": name, "text": text, **more}, format="json")

    def one(self, pk):
        return reverse("yara-rule", args=(pk,))

    def test_others_are_refused(self):
        pk = self.make().data["id"]
        self.client.force_authenticate(_user("yara_ciso", groups=["CISO"]))
        for method, url in (("get", reverse("yara-rules")), ("post", reverse("yara-rules")), ("get", self.one(pk)),
                            ("patch", self.one(pk)), ("delete", self.one(pk)), ("post", reverse("yara-rule-try"))):
            self.assertEqual(getattr(self.client, method)(url).status_code, 403, f"{method} {url}")

    def test_only_a_rule_that_compiles_is_saved(self):
        for text in ("rule broken {", 'include "/etc/hostname"', "", "// nothing\n", "x" * (20 * 1024 + 1)):
            response = self.make(text=text)
            self.assertEqual(response.status_code, 400, text[:20])
        detail = self.make(text="rule broken {").data["detail"]
        self.assertIn("syntax error", detail)
        self.assertNotIn("line 0", detail)  # yara's "no line" is not a line to go and look at
        self.assertEqual(YaraRule.objects.count(), 0)

    def test_a_name_is_plain_and_unique(self):
        self.assertEqual(self.make().status_code, 201)
        for name in ("mine", "<b>", "a/b", ""):
            self.assertEqual(self.make(name=name).status_code, 400, name)

    def test_saved_edited_disabled_and_deleted_rules_are_followed_and_recorded(self):
        with self.assertLogs("audit.workflows", "INFO"):
            made = self.make()
        self.assertEqual(web_sources(), ["web/mine"])
        url = self.one(made.data["id"])
        edited = self.client.patch(url, {"revision": 1, "text": RULE.replace("zebra", "okapi")}, format="json")
        self.assertEqual((edited.status_code, edited.data["revision"]), (200, 2))
        [(_, rules)] = [s for s in load()[0] if s[0] == "web/mine"]
        self.assertTrue(rules.match(data=b"okapi-marker"))
        stale = self.client.patch(url, {"revision": 1, "enabled": False}, format="json")
        self.assertEqual(stale.status_code, 409)
        self.client.patch(url, {"revision": 2, "enabled": False}, format="json")
        self.assertEqual(web_sources(), [])
        history = self.client.get(url).data["history"]
        self.assertEqual([h["action"] for h in history], ["disabled", "changed", "created"])
        self.assertIn("zebra", history[-1]["text"])
        self.assertEqual(self.client.delete(url).status_code, 204)
        last = YaraRuleChange.objects.order_by("-id").first()
        self.assertEqual((last.action, last.name, last.by.username), ("deleted", "mine", "yara_cert"))

    def test_a_slow_or_hungry_rule_is_refused(self):
        compile_heavy = "rule h { strings:" + "".join(f' $a{n}="0000" xor' for n in range(1100)) + " condition: any of them }"
        scan_heavy = "rule s { strings:" + "".join(f" $a{n}=/a{{1,{9100 + n}}}/" for n in range(90)) + " condition: any of them }"
        for text in (compile_heavy, scan_heavy):
            began = time.monotonic()
            response = self.make(text=text)
            self.assertEqual(response.status_code, 400, response.data)
            self.assertLess(time.monotonic() - began, 8)
        self.assertEqual(YaraRule.objects.count(), 0)

    def test_ordinary_long_run_patterns_are_saved(self):
        for n, pattern in enumerate((r"[A-Za-z0-9+\/]{100,}", r"[A-Za-z0-9+\/=]{200,}", r"\w{50,}")):
            response = self.make(name=f"p{n}", text=f"rule p {{ strings: $a = /{pattern}/ condition: $a }}")
            self.assertEqual(response.status_code, 201, response.data)
        quoted = "rule q { strings:" + "".join(f' $a{n} = "$pass{n} = \\" // x"' for n in range(60)) + " condition: any of them }"
        self.assertEqual(self.make(name="quoted", text=quoted).status_code, 201)

    def test_a_comment_hides_no_string_from_the_cap(self):
        text = "rule c { strings:" + "".join(f" $a{n}/**/=/b{{1,{9100 + n}}}/" for n in range(120)) + " condition: any of them }"
        response = self.make(text=text)
        self.assertEqual(response.status_code, 400)
        self.assertIn("at most 100 strings", response.data["detail"])
        fewer = "rule c { strings:" + "".join(f" $a{n}/**/=/b{{1,{9100 + n}}}/" for n in range(90)) + " condition: any of them }"
        self.assertEqual(self.make(text=fewer).status_code, 400)  # and a run of another character shows the overrun

    def test_history_names_the_rule_and_the_author_after_both_are_gone(self):
        pk = self.make().data["id"]
        self.client.delete(self.one(pk))
        User.objects.get(username="yara_cert").delete()
        self.assertEqual({(c.rule_number, c.by_name) for c in YaraRuleChange.objects.all()}, {(pk, "yara_cert")})

    def test_the_number_of_rules_is_bounded(self):
        YaraRule.objects.bulk_create(YaraRule(name=f"r{n}", text=RULE) for n in range(200))
        self.assertEqual(self.make().status_code, 400)


MAIL = b"From: a@b.example\nSubject: s\n\na zebra-marker here\n"


@override_settings(ROOT_URLCONF="suspicious.urls")
class YaraRuleTryTests(CisoSubmissionScopeBase):
    def setUp(self):
        super().setUp()
        cache.clear()
        sync_role_permissions()
        self.as_user(_user("yara_try", groups=["CERT"]))

    def post(self, case_id, text=RULE, road="mail"):
        with mock.patch("api.views.yara_rules.road_of", return_value=road), \
                mock.patch("api.views.yara_rules.from_case", return_value=from_bytes(MAIL)):
            return self.client.post(reverse("yara-rule-try"), {"text": text, "case_id": case_id}, format="json")

    def test_a_draft_alone_is_run_and_nothing_is_written(self):
        got = self.post(self.in_scope.pk)
        self.assertEqual(got.status_code, 200)
        self.assertEqual((got.data["matched"], got.data["results"][0]["item"]), (True, "text body"))
        self.assertNotIn("zebra", repr(got.data))
        self.assertFalse(self.post(self.in_scope.pk, 'rule n { condition: false }').data["matched"])
        self.assertEqual(YaraRule.objects.count(), 0)

    def test_a_broken_draft_and_a_case_not_theirs(self):
        self.assertEqual(self.post(self.in_scope.pk, "rule x {").status_code, 400)
        for case_id, road in ((999999, "mail"), (self.in_scope.pk, "ioc")):
            self.assertEqual(self.post(case_id, road=road).status_code, 404)

    def test_a_cut_mail_is_failed_as_in_a_run(self):
        material = from_bytes(MAIL)
        material.headers_cut = True
        with mock.patch("api.views.yara_rules.road_of", return_value="mail"), \
                mock.patch("api.views.yara_rules.from_case", return_value=material):
            got = self.client.post(reverse("yara-rule-try"), {"text": RULE, "case_id": self.in_scope.pk}, format="json")
        self.assertIn("failed", [r["status"] for r in got.data["results"]])

    def test_one_try_at_a_time(self):
        user = User.objects.get(username="yara_try")
        cache.add(f"yara_try:pending:{user.pk}", 1, 60)
        self.assertEqual(self.post(self.in_scope.pk).status_code, 429)
