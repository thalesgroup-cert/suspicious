from django.test import TestCase

from score_process.scoring.sources import SourceVerdict
from workflows.facts import Fact
from workflows.scoring import RunInput, score_run


def run(**kw):
    base = dict(deny_reason="", sender_proven=False, message_facts=[], item_facts={}, item_sources={}, unsatisfied=[],
                planned=4, answered=4)
    return RunInput(**{**base, **kw})


def src(name, tier, verdict):
    return SourceVerdict(name, tier, 1.0, verdict, None, False, "")


class ScoreRunTests(TestCase):
    def test_an_unproven_clean_mail_is_inconclusive(self):
        v = score_run(run())
        self.assertEqual((v.level, v.rule, v.score), ("Inconclusive", "nothing-found", 5))
        self.assertEqual(v.reason, "Nothing suspicious found, sender not proven.")

    def test_thresholds(self):
        # header caps at 8, so spread over groups: header 8 + text 8 + auth 6 + lookalike 12 ...
        cases = [(5, "Inconclusive", 5), (6, "Suspicious", 5), (14, "Suspicious", 7), (15, "Dangerous", 8),
                 (25, "Dangerous", 10)]
        groups = ["header", "text", "auth", "lookalike", "attachment_file", "host", "thread"]
        for points, level, score in cases:
            facts, left = [], points
            for g in groups:
                take = min(left, {"header": 8, "text": 8, "auth": 6, "lookalike": 12, "attachment_file": 15, "host": 12,
                                  "thread": 15}[g])
                if take:
                    facts.append(Fact(g, g, take, ""))
                left -= take
            v = score_run(run(message_facts=facts))
            self.assertEqual((v.points, v.level, v.score), (points, level, score))

    def test_points_rules_are_named(self):
        self.assertEqual(score_run(run(message_facts=[Fact("a", "lookalike", 12, ""), Fact("b", "text", 3, "")])).rule,
                         "points-dangerous")
        self.assertEqual(score_run(run(message_facts=[Fact("a", "text", 6, "")])).rule, "points-suspicious")

    def test_deny_list_wins(self):
        v = score_run(run(deny_reason="sender on the deny list", sender_proven=True, planned=5, answered=1))
        self.assertEqual((v.level, v.score, v.confidence, v.rule), ("Dangerous", 10, 100, "deny-listed"))
        self.assertIn("deny list", v.reason)

    def test_three_hundred_links_count_as_the_worst_one(self):
        items = {("link", f"https://l{i}.example"): [Fact("ip_host", "host", 5, "")] for i in range(300)}
        v = score_run(run(item_facts=items))
        self.assertEqual((v.level, v.points), ("Inconclusive", 5))

    def test_item_types_add_up(self):
        items = {("link", "https://a.example"): [Fact("x", "host", 5, "")],
                 ("domain", "b.example"): [Fact("y", "lookalike", 4, "")],
                 ("attachment", "c.pdf"): [Fact("z", "attachment_file", 3, "")]}
        self.assertEqual(score_run(run(item_facts=items)).points, 12)

    def test_two_strong_sources_must_agree_on_the_same_item(self):
        key = ("link", "https://l.example")
        same = score_run(run(item_sources={key: [src("a", 2, "malicious"), src("b", 2, "malicious")]}))
        self.assertEqual((same.level, same.rule), ("Dangerous", "item-dangerous"))
        self.assertEqual(same.score, 8)
        two = {("link", f"https://l{i}.example"): [src("a", 2, "malicious"), src("c", 1, "clean")] for i in range(2)}
        v = score_run(run(item_sources=two))
        self.assertEqual((v.level, v.rule, v.score), ("Suspicious", "item-suspicious", 5))

    def test_a_suspicious_item_with_six_points_is_a_points_verdict(self):
        key = ("link", "https://l.example")
        sources = {key: [src("a", 2, "suspicious")]}
        v = score_run(run(item_sources=sources, item_facts={key: [Fact("x", "host", 6, "")]}))
        self.assertEqual((v.level, v.rule), ("Suspicious", "points-suspicious"))

    def test_safe_needs_a_proven_sender_and_every_required_check(self):
        proven = score_run(run(sender_proven=True, message_facts=[Fact("a", "header", 3, "")]))
        self.assertEqual((proven.level, proven.rule, proven.score), ("Safe", "sender-proven", 3))
        self.assertEqual(score_run(run(sender_proven=True)).score, 0)
        missed = score_run(run(sender_proven=True, unsatisfied=["Attachments", "Links"]))
        self.assertEqual((missed.level, missed.rule, missed.score), ("Inconclusive", "not-checked", 5))
        self.assertIn("Attachments", missed.reason)
        self.assertIn("Links", missed.reason)
        self.assertEqual(score_run(run(unsatisfied=["Links"])).rule, "not-checked")

    def test_a_proven_sender_does_not_hide_points(self):
        v = score_run(run(sender_proven=True, message_facts=[Fact("a", "text", 6, "")]))
        self.assertEqual(v.level, "Suspicious")

    def test_confidence(self):
        self.assertEqual(score_run(run(planned=3, answered=2)).confidence, 67)
        self.assertEqual(score_run(run(planned=0, answered=0)).confidence, 0)

    def test_text_in_the_reason_is_clipped_and_stripped_of_hidden_characters(self):
        label = "https://\u202e" + "q" * 300
        key = ("link", label)
        flagged = [src("a", 2, "malicious"), src("c", 1, "clean")]
        for data in (run(item_sources={key: flagged}), run(item_sources={key: [src("a", 1, "malicious")]}),
                     run(deny_reason=label)):
            reason = score_run(data).reason
            self.assertNotIn("\u202e", reason)
            self.assertLessEqual(reason.count("q"), 120)

    def test_confidence_never_passes_one_hundred(self):
        self.assertEqual(score_run(run(planned=2, answered=5)).confidence, 100)
