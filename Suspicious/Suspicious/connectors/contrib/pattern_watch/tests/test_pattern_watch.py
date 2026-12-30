import time
from types import SimpleNamespace
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from case_handler.models import Case, CaseHasFileOrMail
from connectors.contrib.pattern_watch.connector import PatternWatchConnector
from connectors.contrib.pattern_watch.matcher import case_texts, match_rule, validate_rule
from mail_feeder.models import ArtifactIsUrl, Mail, MailArtifact, MailBody
from settings.models import CaseWatchHit, WatchRule
from url_process.models import URL


class ValidateRuleTest(SimpleTestCase):
    def test_good_and_bad_rules(self):
        self.assertIsNone(validate_rule("invoice", False, ["subject"]))
        self.assertIsNone(validate_rule(r"INV-\d{6}", True, []))
        for args in (("", False, []), ("   ", False, []), ("x" * 501, False, []),
                     ("a", False, ["colour"]), ("(", True, []),
                     ("(a+)+$", True, []), ("(.*)*x", True, []), ("(\\w+\\s?)*", True, [])):
            with self.subTest(args=args):
                self.assertIsNotNone(validate_rule(*args))

    def test_a_keyword_is_never_read_as_a_regex(self):
        self.assertIsNone(validate_rule("(a+)+", False, []))
        rule = SimpleNamespace(pattern="(a+)+", is_regex=False, fields=[])
        self.assertEqual(match_rule(rule, {"body": ["x (a+)+ y"]})[0], "body")


class MatchRuleTest(SimpleTestCase):
    def rule(self, pattern, regex=False, fields=()):
        return SimpleNamespace(pattern=pattern, is_regex=regex, fields=list(fields))

    def test_keyword_is_case_insensitive_and_gives_a_one_line_excerpt(self):
        field, excerpt = match_rule(self.rule("Project Falcon"), {"body": ["Hello\n  the project falcon\nlaunch"]})
        self.assertEqual(field, "body")
        self.assertEqual(excerpt, "Hello the project falcon launch")

    def test_the_rule_only_looks_in_its_own_fields(self):
        texts = {"subject": ["Falcon"], "body": ["nothing"]}
        self.assertIsNone(match_rule(self.rule("falcon", fields=["body"]), texts))
        self.assertEqual(match_rule(self.rule("falcon", fields=["subject"]), texts)[0], "subject")
        self.assertEqual(match_rule(self.rule("falcon"), texts)[0], "subject")

    def test_regex_and_no_match(self):
        self.assertEqual(match_rule(self.rule(r"INV-\d{4}", True), {"url": ["https://x.test/INV-2026"]})[0], "url")
        self.assertIsNone(match_rule(self.rule(r"INV-\d{4}", True), {"url": ["https://x.test/inv-26"]}))

    def test_a_backtracking_pattern_the_guard_misses_is_stopped_by_the_time_limit(self):
        # (a|a)* passes the nested-quantifier check but backtracks exponentially on "aaaa...!"
        self.assertIsNone(validate_rule("(a|a)*$", True, []))
        with patch("connectors.contrib.pattern_watch.matcher.SEARCH_TIMEOUT", 0.05):
            started = time.monotonic()
            self.assertIsNone(match_rule(self.rule("(a|a)*$", True), {"body": ["a" * 60 + "!"]}))
            self.assertLess(time.monotonic() - started, 2)

    def test_a_long_text_is_cut_not_skipped(self):
        body = "a" * 150_000 + "needle"
        self.assertIsNone(match_rule(self.rule("needle"), {"body": [body]}))
        self.assertIsNotNone(match_rule(self.rule("needle"), {"body": ["needle" + "a" * 150_000]}))


class GroupedConditionsTest(SimpleTestCase):
    TEXTS = {"subject": ["Invoice 42"], "body": ["please wire the money"], "sender": ["cfo@evil.test"]}

    def rule(self, join, *more, pattern="invoice", fields=("subject",)):
        return SimpleNamespace(pattern=pattern, is_regex=False, fields=list(fields),
                               conditions={"join": join, "more": list(more)} if more else {})

    def cond(self, pattern, *fields, is_regex=False):
        return {"pattern": pattern, "is_regex": is_regex, "fields": list(fields)}

    def test_all_needs_every_condition_each_in_its_own_fields(self):
        hit = match_rule(self.rule("all", self.cond("wire", "body"), self.cond(r"@evil\.", "sender", is_regex=True)), self.TEXTS)
        self.assertEqual((hit[0], hit[1]), ("subject", "Invoice 42"))  # the first condition's match
        self.assertIsNone(match_rule(self.rule("all", self.cond("wire", "subject")), self.TEXTS))

    def test_any_needs_one_condition(self):
        rule = self.rule("any", self.cond("wire", "body"), pattern="nothing")
        self.assertEqual(match_rule(rule, self.TEXTS)[0], "body")
        self.assertIsNone(match_rule(self.rule("any", self.cond("zzz"), pattern="nothing"), self.TEXTS))


def _case(user, subject="Hello", body="plain", sender="a@x.test", urls=()):
    mail = Mail.objects.create(subject=subject, mail_from=sender, date=timezone.now(),
                               mail_body=MailBody.objects.create(body_value=body, fuzzy_hash="h"))
    for u in urls:
        art = MailArtifact.objects.create(mail=mail, artifact_type="URL", artifact_score=0, artifact_confidence=0)
        art.artifactIsUrl = ArtifactIsUrl.objects.create(url=URL.objects.create(address=u), artifact=art)
        art.save(update_fields=["artifactIsUrl"])
    case = Case.objects.create(description="", reporter=user)
    case.fileOrMail = CaseHasFileOrMail.objects.create(case=case, mail=mail)
    case.save(update_fields=["fileOrMail"])
    return case


class ConnectorTest(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user(username="pw", password="x")

    def _run(self, case, recipients="soc@x.test, lead@x.test"):
        conn = PatternWatchConnector(config={"recipients": recipients})
        with patch("score_process.score_utils.send_mail.send_email_service.SendMailService.send_html") as send:
            conn.on_case_finalised(SimpleNamespace(case_id=case.id))
        return send

    def test_case_texts_gathers_subject_body_sender_and_urls(self):
        t = case_texts(_case(self.user, "S", "B", "f@x.test", ["https://u.test/a"]))
        self.assertEqual((t["subject"], t["body"], t["sender"], t["url"]), (["S"], ["B"], ["f@x.test"], ["https://u.test/a"]))

    def test_a_hit_is_recorded_and_mailed_to_every_recipient_once(self):
        WatchRule.objects.create(name="Falcon", pattern="falcon", user=self.user)
        case = _case(self.user, body="about project FALCON")
        send = self._run(case)
        hit = CaseWatchHit.objects.get(case=case)
        self.assertEqual((hit.rule_name, hit.field, hit.alerted), ("Falcon", "body", True))
        self.assertEqual({c.kwargs["recipient"] for c in send.call_args_list}, {"soc@x.test", "lead@x.test"})
        self.assertIn("Falcon", send.call_args.kwargs["subject"])
        self.assertEqual(self._run(case).call_count, 0)  # redelivery: no second alert

    def test_html_in_the_mail_text_is_escaped_in_the_alert(self):
        WatchRule.objects.create(name="X", pattern="boom", user=self.user)
        send = self._run(_case(self.user, body="<script>boom()</script>"))
        html = send.call_args.kwargs["html"]
        self.assertNotIn("<script>", html)
        self.assertIn("&lt;script&gt;", html)

    def test_no_match_and_disabled_rules_do_nothing(self):
        WatchRule.objects.create(name="Off", pattern="hello", enabled=False, user=self.user)
        WatchRule.objects.create(name="Miss", pattern="zzz", user=self.user)
        send = self._run(_case(self.user))
        self.assertEqual((CaseWatchHit.objects.count(), send.call_count), (0, 0))

    def test_without_recipients_hits_are_recorded_but_nobody_is_mailed(self):
        WatchRule.objects.create(name="Hello", pattern="hello", user=self.user)
        case = _case(self.user)
        send = self._run(case, recipients="")
        self.assertEqual(send.call_count, 0)
        self.assertFalse(CaseWatchHit.objects.get(case=case).alerted)

    def test_a_failed_mail_raises_and_the_retry_sends_it(self):
        WatchRule.objects.create(name="Hello", pattern="hello", user=self.user)
        case = _case(self.user)
        conn = PatternWatchConnector(config={"recipients": "soc@x.test"})
        path = "score_process.score_utils.send_mail.send_email_service.SendMailService.send_html"
        with patch(path, side_effect=OSError("smtp down")), self.assertRaises(RuntimeError):
            conn.on_case_finalised(SimpleNamespace(case_id=case.id))
        self.assertFalse(CaseWatchHit.objects.get(case=case).alerted)
        with patch(path) as send:
            conn.on_case_finalised(SimpleNamespace(case_id=case.id))
        self.assertEqual(send.call_count, 1)
        self.assertTrue(CaseWatchHit.objects.get(case=case).alerted)

    def test_a_stored_grouped_rule_hits_only_when_its_conditions_hold(self):
        more = {"join": "all", "more": [{"pattern": "wire", "is_regex": False, "fields": ["body"]}]}
        WatchRule.objects.create(name="Both", pattern="hello", conditions=more, user=self.user)
        self._run(_case(self.user))
        self.assertEqual(CaseWatchHit.objects.count(), 0)
        self._run(_case(self.user, body="wire it"))
        self.assertEqual(CaseWatchHit.objects.get().rule_name, "Both")

    def test_a_deleted_rule_keeps_its_hit(self):
        rule = WatchRule.objects.create(name="Hello", pattern="hello", user=self.user)
        case = _case(self.user)
        self._run(case)
        rule.delete()
        self.assertEqual(CaseWatchHit.objects.get(case=case).rule_name, "Hello")
