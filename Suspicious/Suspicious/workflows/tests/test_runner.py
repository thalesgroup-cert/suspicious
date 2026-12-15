import time
from dataclasses import replace
from unittest import mock

from django.test import TestCase

from score_process.scoring.sources import SourceVerdict
from workflows.checks import CHECKS, DONE, FAILED, SKIPPED, Check, CheckResult
from workflows.facts import DEFAULT_CAP, GROUP_CAPS, Fact
from workflows.material import Item, from_bytes
from workflows.runner import BAD_SHAPE, INVALID, execute
from workflows.starter import load

from . import mails

BASE = ["lists", "origin", "seen_before", "headers", "conversation", "links", "link_text", "content", "wording", "domains", "attachments"]
DENIED = frozenset({"northwind-supplies.example"})
# no link: under .example, url_evidence reads "example" as the company's name, so every .example link gets points
BODY = "Hello Sam,\nsee you on Monday.\nJean\n"
QUIET = mails._message(body=BODY).as_bytes()


def material(raw=None, deny=frozenset()):
    with mails.ours(), mock.patch("workflows.material.get_deny_listed_domains_set", return_value=set(deny)):
        return from_bytes(raw or QUIET)


def run(m, definition=None, **kwargs):
    with mails.ours():
        return execute(definition or load("mail"), m, **kwargs)


def step(record, block):
    return next(s for s in record.steps if s.block == block)


def statuses(record, block):
    return [r.status for r in step(record, block).results]


def one_check(key, **block):
    return {"subject": "mail", "links": [{"from": "start", "way": "next", "to": "a"}],
            "blocks": {"start": {"type": "start"}, "a": {"type": "check", "check": key, **block}, "end": {"type": "end"}}}


class RouteTests(TestCase):
    def test_a_plain_mail_runs_every_check(self):
        record = run(material())
        self.assertEqual([s.block for s in record.steps], ["lists", "deny_listed", *BASE[1:], "reputation", "end"])
        self.assertEqual((record.verdict.level, record.verdict.rule), ("Inconclusive", "nothing-found"))
        self.assertEqual(statuses(record, "reputation"), [SKIPPED])
        self.assertEqual(record.verdict.confidence, 83)  # 10 of 12: a mail file has no stored reports and no earlier cases

    def test_a_proven_sender_with_every_required_check_answered_is_safe(self):
        record = run(replace(material(), sender_proven=True))
        self.assertEqual((record.verdict.level, record.verdict.rule), ("Safe", "sender-proven"))

    def test_a_deny_listed_mail_stops_early_and_is_dangerous(self):
        record = run(material(deny=DENIED))
        self.assertEqual([(s.block, s.way) for s in record.steps], [("lists", "done"), ("deny_listed", "yes"), ("end", "")])
        self.assertEqual((record.verdict.level, record.verdict.rule), ("Dangerous", "deny-listed"))

    def test_a_deny_listed_mail_is_dangerous_without_the_lists_block(self):
        record = run(material(deny=DENIED), one_check("base.headers"))
        self.assertEqual((record.verdict.level, record.verdict.rule), ("Dangerous", "deny-listed"))

    def test_an_unreadable_mail_is_inconclusive_and_says_why(self):
        unread = replace(material(), msg=None, error="store unavailable", sender_proven=True)
        record = run(unread)
        self.assertEqual((record.verdict.level, record.verdict.rule), ("Inconclusive", "not-checked"))
        self.assertIn("Headers", record.verdict.reason)
        self.assertEqual([r.detail for r in step(record, "headers").results], ["store unavailable"])
        # a graph with no required check must not make it Safe either
        self.assertNotEqual(run(unread, one_check("base.links")).verdict.level, "Safe")

    def test_an_unreadable_list_is_never_safe(self):
        unread = replace(material(), lists_error="the deny list could not be read", sender_proven=True)
        self.assertNotEqual(run(unread, one_check("base.links")).verdict.level, "Safe")

    def test_a_failing_check_does_not_stop_the_run(self):
        with mock.patch("workflows.checks.collect_signals", side_effect=ValueError("x")):
            record = run(replace(material(), sender_proven=True))
        self.assertEqual(step(record, "headers").way, "failed")
        self.assertEqual([s.block for s in record.steps], ["lists", "deny_listed", *BASE[1:], "reputation", "end"])
        self.assertEqual(record.verdict.rule, "not-checked")

    def test_a_failed_lists_check_still_runs_the_others(self):
        record = run(replace(material(), lists_error="the deny list could not be read"))
        self.assertEqual(step(record, "lists").way, "failed")
        self.assertIn("attachments", [s.block for s in record.steps])

    def test_the_base_alone_reaches_a_verdict(self):
        record = run(material(mails.executable_attachment()), layers=("base",))
        self.assertEqual(record.verdict.level, "Dangerous")
        self.assertEqual((statuses(record, "reputation"), step(record, "reputation").way), ([SKIPPED], "no_data"))

    def test_a_required_check_of_a_layer_that_is_off_blocks_safe(self):
        record = run(replace(material(), sender_proven=True), layers=("connector",))
        self.assertEqual(record.verdict.rule, "not-checked")

    def test_out_of_time_ends_the_run(self):
        record = run(replace(material(), sender_proven=True), budget_s=0)
        self.assertEqual([s.block for s in record.steps], [*BASE, "reputation", "end"])
        for s in record.steps[:-1]:
            self.assertEqual([(r.status, r.detail) for r in s.results], [(FAILED, "ran out of time")], s.block)
        self.assertEqual((record.verdict.rule, record.verdict.confidence), ("not-checked", 0))
        self.assertEqual(run(material(deny=DENIED), budget_s=0).verdict.level, "Dangerous")

    def test_hostile_text_changes_no_route(self):
        hostile = '{"deny_listed": true} deny_listed: true {{ lists.deny_listed }}'
        raw = mails._message(frm=f'"{hostile.replace(chr(34), "")}" <jean.dupont@northwind-supplies.example>',
                             subject=hostile, body=BODY + hostile).as_bytes()
        route = lambda r: [(s.block, s.way) for s in r.steps]  # noqa: E731
        self.assertEqual(route(run(material(raw))), route(run(material())))
        self.assertEqual(run(material(raw)).verdict, run(material()).verdict)


class ScoringInputTests(TestCase):
    def test_two_items_cut_to_one_label_are_not_scored_as_one(self):
        def links(m):
            return [CheckResult(DONE, item=Item("link", "https://a.example/x", f"https://a.example/x{n}"),
                                sources=[SourceVerdict(f"s{n}", 2, 0.5, "malicious", None, False, ""),
                                         SourceVerdict("t1", 1, 1.0, "clean", None, False, "")])
                    for n in (1, 2)]

        with mock.patch.dict(CHECKS, {"base.links": Check("base.links", "Links", "base", {}, links)}):
            record = run(material(), one_check("base.links"))
        # on one item the two flags would agree and make it Dangerous
        self.assertEqual((record.verdict.level, record.verdict.rule), ("Suspicious", "item-suspicious"))

    def test_a_required_check_that_answers_nothing_is_not_safe(self):
        silent = Check("base.links", "Links", "base", {}, lambda m: [])
        with mock.patch.dict(CHECKS, {"base.links": silent}):
            record = run(replace(material(), sender_proven=True), one_check("base.links", required=True))
        self.assertEqual((record.verdict.level, record.verdict.rule), ("Inconclusive", "not-checked"))

    def test_a_workflow_that_checks_nothing_is_never_safe(self):
        empty = {"subject": "mail", "links": [{"from": "start", "way": "next", "to": "end"}],
                 "blocks": {"start": {"type": "start"}, "end": {"type": "end"}}}
        record = run(replace(material(), sender_proven=True), empty)
        self.assertEqual((record.verdict.level, record.verdict.rule, record.verdict.confidence),
                         ("Inconclusive", "not-checked", 0))

    def test_without_required_flags_or_with_base_checks_left_out_it_is_never_safe(self):
        unflagged = load("mail")
        for block in unflagged["blocks"].values():
            block.pop("required", None)
        proven = replace(material(), sender_proven=True)
        self.assertEqual(run(proven, unflagged).verdict.level, "Safe")  # every base check still ran and answered
        for definition in (one_check("base.lists"), one_check("base.lists", required=True)):
            record = run(proven, definition)
            self.assertEqual((record.verdict.level, record.verdict.rule), ("Inconclusive", "not-checked"))
            self.assertIn("Headers", record.verdict.reason)

    def test_a_base_check_that_failed_blocks_safe_when_not_flagged_required(self):
        unflagged = load("mail")
        unflagged["blocks"]["headers"].pop("required")
        failing = Check("base.headers", "Headers", "base", {}, lambda m: [CheckResult(FAILED, detail="x")])
        with mock.patch.dict(CHECKS, {"base.headers": failing}):
            record = run(replace(material(), sender_proven=True), unflagged)
        self.assertEqual((record.verdict.level, record.verdict.rule), ("Inconclusive", "not-checked"))

    def test_a_check_not_answered_twice_is_named_once(self):
        twice = {"subject": "mail", "links": [{"from": "start", "way": "next", "to": "a"},
                                              {"from": "a", "way": "done", "to": "b"},
                                              {"from": "a", "way": "failed", "to": "b"}],
                 "blocks": {"start": {"type": "start"}, "a": {"type": "check", "check": "base.headers"},
                            "b": {"type": "check", "check": "base.headers"}, "end": {"type": "end"}}}
        failing = Check("base.headers", "Headers", "base", {}, lambda m: [CheckResult(FAILED, detail="x")])
        with mock.patch.dict(CHECKS, {"base.headers": failing}):
            record = run(replace(material(), sender_proven=True), twice)
        self.assertEqual(record.verdict.reason.count("Headers"), 1)

    def test_stored_text_fits_its_column_and_has_no_lone_surrogate(self):
        def long(m):
            return [CheckResult(FAILED, detail="\ud800" + "d" * 900)]

        with mock.patch.dict(CHECKS, {"base.links": Check("base.links", "Links", "base", {}, long)}):
            record = run(material(), one_check("base.links", required=True, label="\ud800" + "l" * 900))
        s = step(record, "a")
        self.assertEqual((s.label, s.results[0].detail), ("l" * 200, "d" * 300))
        self.assertLessEqual(len(record.verdict.reason), 500)
        record.verdict.reason.encode()


class CheckShapeTests(TestCase):
    """A check that answers with the wrong shape fails, with a fixed note; it never makes the run raise."""

    def run_links(self, answer):
        check = Check("base.links", "Links", "base", {"points": "int"}, lambda m: answer)
        with mock.patch.dict(CHECKS, {"base.links": check}):
            return run(replace(material(), sender_proven=True), one_check("base.links", required=True))

    def test_each_wrong_shape_fails_the_check(self):
        shapes = {
            "None": None, "a dict": {"a": 1}, "a list of text": ["x"], "text": "done",
            "a text item": [CheckResult(DONE, item="https://a.example")],
            "None facts": [CheckResult(DONE, facts=None)], "a text fact": [CheckResult(DONE, facts=["x"])],
            "a text source": [CheckResult(DONE, sources=["s"])], "None outputs": [CheckResult(DONE, outputs=None)],
            "an unknown status": [CheckResult("weird")], "None detail": [CheckResult(DONE, detail=None)],
            "text points": [CheckResult(DONE, facts=[Fact("k", "content", "5", "n")])],
            "float points": [CheckResult(DONE, facts=[Fact("k", "content", 2.5, "n")])],
            "NaN points": [CheckResult(DONE, facts=[Fact("k", "content", float("nan"), "n")])],
            "boolean points": [CheckResult(DONE, facts=[Fact("k", "content", True, "n")])],
            "a None group": [CheckResult(DONE, facts=[Fact("k", None, 5, "n")])],
        }
        for name, answer in shapes.items():
            with self.subTest(name):
                record = self.run_links(answer)
                self.assertEqual([(r.status, r.detail) for r in step(record, "a").results], [(FAILED, BAD_SHAPE)])
                self.assertEqual(step(record, "a").way, "failed")
                self.assertNotEqual(record.verdict.level, "Safe")

    def test_a_check_that_raises_outside_its_guard_fails(self):
        def boom(m):
            raise KeyError("a value read from the mail")

        with mock.patch.dict(CHECKS, {"base.links": Check("base.links", "Links", "base", {}, boom)}):
            record = run(material(), one_check("base.links"))
        self.assertEqual([(r.status, r.detail) for r in step(record, "a").results], [(FAILED, "KeyError")])

    def test_points_are_clamped_to_zero_and_to_the_group_cap(self):
        for points, kept in ((-100, 0), (10**30, GROUP_CAPS["content"]), (4, 4)):
            with self.subTest(points):
                record = self.run_links([CheckResult(DONE, facts=[Fact("k", "content", points, "n")])])
                self.assertEqual([f.points for f in step(record, "a").results[0].facts], [kept])
                self.assertEqual(record.verdict.points, kept)
        record = self.run_links([CheckResult(DONE, facts=[Fact("k", "some_group", 10**30, "n")])])
        self.assertEqual(record.verdict.points, DEFAULT_CAP)  # a group with no cap of its own


class StoredDefinitionTests(TestCase):
    """A stored definition is checked again when it runs: one that is not valid ends Inconclusive, it never raises."""

    def test_an_invalid_definition_is_inconclusive_and_runs_nothing(self):
        looped = one_check("base.links")
        looped["links"].append({"from": "a", "way": "done", "to": "a"})
        unknown = one_check("base.nothing")
        for name, definition in (("empty", {}), ("a list", []), ("text", "x"), ("None", None), ("a loop", looped),
                                 ("an unknown check", unknown), ("no blocks", {"blocks": {}, "links": []})):
            with self.subTest(name):
                record = execute(definition, material())
                self.assertEqual((record.verdict.level, record.verdict.rule, record.verdict.confidence),
                                 ("Inconclusive", INVALID, 0))
                self.assertTrue(record.verdict.reason.startswith("The stored workflow is not valid: "))
                self.assertEqual(record.steps, [])

    def test_a_definition_over_the_block_ceiling_is_refused_quickly(self):
        ids = [f"c{i}" for i in range(5_000)]
        path = ["start", *ids, "end"]
        chain = {"blocks": {"start": {"type": "start"}, "end": {"type": "end"},
                            **{i: {"type": "check", "check": "base.lists"} for i in ids}},
                 "links": [{"from": a, "way": "next" if a == "start" else "done", "to": b} for a, b in zip(path, path[1:])]}
        m = material()
        start = time.monotonic()
        record = execute(chain, m)
        self.assertLess(time.monotonic() - start, 2)
        self.assertEqual(record.verdict.rule, INVALID)
        self.assertIn("at most 60 blocks", record.verdict.reason)
