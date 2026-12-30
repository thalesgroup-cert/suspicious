"""The text pattern check: what it reads, what it answers, and that a bad or slow pattern cannot hurt a run."""
import time
from dataclasses import replace
from unittest import mock

from django.test import TestCase

from workflows import patterns
from workflows.checks import DONE, FAILED
from workflows.graph import validate
from workflows.checks import declared_outputs
from workflows.material import from_bytes
from workflows.runner import execute

from . import mails

BODY = "Hello Sam,\nplease pay invoice 8841 today.\nSee https://northwind-supplies.example/pay now.\n"
RAW = mails._message(subject="Urgent: invoice 8841", body=BODY).as_bytes()


def material(raw=RAW):
    with mails.ours(), mock.patch("workflows.material.get_deny_listed_domains_set", return_value=set()):
        return from_bytes(raw)


def block(field, pattern):
    return {"type": "check", "check": "base.regex", "field": field, "pattern": pattern}


def definition(field, pattern, then=None):
    blocks = {"start": {"type": "start"}, "re": block(field, pattern), "end": {"type": "end"}}
    links = [{"from": "start", "way": "next", "to": "re"}]
    if then:
        blocks["d"] = {"type": "decision", "branches": [{"way": "hit", "join": "all", "conditions": [
            {"block": "re", "output": "matched", "op": "is", "value": True}]}]}
        links += [{"from": "re", "way": "done", "to": "d"}]
    return {"blocks": blocks, "links": links}


def matched(field, pattern, raw=RAW):
    results = patterns.run(material(raw), block(field, pattern))
    return results[0].status, results[0].outputs.get("matched"), results


class ReadsEachField(TestCase):
    def test_subject(self):
        self.assertEqual(matched("subject", r"invoice\s+\d+")[:2], (DONE, True))
        self.assertEqual(matched("subject", r"password")[:2], (DONE, False))

    def test_sender(self):
        self.assertEqual(matched("sender", r"northwind-supplies\.example")[:2], (DONE, True))
        self.assertEqual(matched("sender", r"^nobody@")[:2], (DONE, False))

    def test_body_text(self):
        self.assertEqual(matched("body", r"pay invoice 8841")[:2], (DONE, True))
        self.assertEqual(matched("body", r"wire transfer")[:2], (DONE, False))

    def test_headers(self):
        self.assertEqual(matched("headers", r"(?m)^Message-ID:")[:2], (DONE, True))
        self.assertEqual(matched("headers", r"X-Mailer")[:2], (DONE, False))

    def test_links_any_link_matches(self):
        self.assertEqual(matched("links", r"northwind-supplies\.example/pay")[:2], (DONE, True))
        self.assertEqual(matched("links", r"evil\.example")[:2], (DONE, False))

    def test_matching_is_case_insensitive(self):
        self.assertEqual(matched("subject", r"URGENT")[:2], (DONE, True))

    def test_a_mail_that_could_not_be_read_fails_the_check(self):
        unread = replace(material(), msg=None, error="the mail could not be parsed")
        result = patterns.run(unread, block("subject", "x"))[0]
        self.assertEqual((result.status, result.detail), (FAILED, "the mail could not be parsed"))


class NeverQuotesTheMail(TestCase):
    def test_the_result_names_no_text_of_the_mail(self):
        for field, pattern in (("subject", "invoice"), ("body", "pay invoice"), ("sender", "northwind")):
            _, _, results = matched(field, pattern)
            for r in results:
                self.assertNotIn("8841", r.detail + str(r.outputs))
                self.assertNotIn("northwind", r.detail + str(r.outputs))


class BadOrSlowPatterns(TestCase):
    def test_a_pattern_that_does_not_compile_is_a_problem_and_a_failed_check(self):
        found = validate(definition("subject", "(unclosed"), declared_outputs())
        self.assertTrue([p for p in found if p.block == "re" and "pattern" in p.message.lower()])
        self.assertEqual(matched("subject", "(unclosed")[0], FAILED)

    def test_an_unknown_field_is_a_problem(self):
        found = validate(definition("cc", "x"), declared_outputs())
        self.assertTrue([p for p in found if p.block == "re" and "field" in p.message.lower()])

    def test_an_empty_or_too_long_pattern_is_a_problem(self):
        for pattern in ("", "a" * (patterns.MAX_PATTERN + 1), 5, None):
            found = validate(definition("subject", pattern), declared_outputs())
            self.assertTrue([p for p in found if p.block == "re"], repr(pattern)[:20])

    def test_a_valid_definition_has_no_problem(self):
        self.assertEqual(validate(definition("subject", "invoice", then=True), declared_outputs()), [])

    def test_a_pattern_that_backtracks_for_ever_fails_fast_and_the_run_goes_on(self):
        raw = mails._message(subject="a" * 60 + "!").as_bytes()
        start = time.monotonic()
        status, _, results = matched("subject", r"(a|aa)+$", raw=raw)  # the library has no answer for this one in time
        self.assertEqual(status, FAILED)
        self.assertLess(time.monotonic() - start, patterns.TIMEOUT_S + 3)
        self.assertNotIn("a" * 10, results[0].detail)


class InARun(TestCase):
    def test_a_decision_can_read_the_answer(self):
        with mails.ours():
            hit = execute(definition("subject", "invoice", then=True), material())
            miss = execute(definition("subject", "password", then=True), material())
        way = lambda rec: next(s.way for s in rec.steps if s.block == "d")  # noqa: E731
        self.assertEqual((way(hit), way(miss)), ("hit", "otherwise"))

    def test_the_step_is_recorded_like_any_check(self):
        with mails.ours():
            record = execute(definition("subject", "invoice"), material())
        step = next(s for s in record.steps if s.block == "re")
        self.assertEqual((step.way, step.results[0].status), ("done", DONE))

    def test_a_bad_stored_pattern_is_not_run(self):
        with mails.ours():
            record = execute(definition("subject", "(unclosed"), material())
        self.assertEqual(record.verdict.rule, "invalid-workflow")


class WhatMatched(TestCase):
    """A try may show the text a pattern found; a stored run never does."""

    def detail(self, pattern, show, field="body"):
        return patterns.run(replace(material(), show_matches=show), block(field, pattern))[0].detail

    def test_a_run_says_only_found(self):
        self.assertEqual(self.detail(r"invoice \d+", False), "found")

    def test_a_try_shows_the_matched_text(self):
        self.assertEqual(self.detail(r"invoice \d+", True), 'found: "invoice 8841"')

    def test_the_shown_text_is_cut_and_printable(self):
        shown = self.detail(r"(?s)Hello.*now", True)
        self.assertLessEqual(len(shown), len('found: ""') + patterns.MAX_EXCERPT + 1)
        self.assertTrue(shown.endswith('…"'))
        self.assertNotIn("\n", shown)

    def test_nothing_found_or_an_empty_match_shows_no_text(self):
        self.assertEqual(self.detail(r"wire transfer", True), "not found")
        self.assertEqual(self.detail(r"(?=invoice)", True), "found")

    def test_a_link_match_is_not_shown(self):
        # a link can carry a token in its query, which the run's item labels leave out on purpose
        self.assertEqual(self.detail(r"northwind-supplies\.example/pay", True, "links"), "found")

    def test_the_text_is_not_logged_by_a_whole_try(self):
        import logging
        seen = []
        handler = logging.Handler()
        handler.emit = lambda record: seen.append(record.getMessage())
        root = logging.getLogger()
        root.addHandler(handler)
        level = root.level
        root.setLevel(logging.DEBUG)
        try:
            record = execute(definition("body", r"invoice \d+"), replace(material(), show_matches=True))
        finally:
            root.removeHandler(handler)
            root.setLevel(level)
        self.assertIn('found: "invoice 8841"', [r.detail for s in record.steps for r in s.results])
        self.assertEqual([m for m in seen if "8841" in m], [])
