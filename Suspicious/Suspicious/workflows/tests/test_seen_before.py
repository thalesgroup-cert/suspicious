from unittest import mock

from django.contrib.auth.models import User
from django.test import TestCase
from django.utils import timezone

from case_handler.models import Case, CaseHasFileOrMail
from mail_feeder.models import Mail
from workflows.checks import CHECKS, DONE, FAILED, NO_DATA, SKIPPED
from workflows.material import from_bytes, from_case
from workflows.runner import execute
from workflows.starter import load

from . import mails

SENDER = "jean.dupont@northwind-supplies.example"


class SeenBeforeTests(TestCase):
    def setUp(self):
        self.reporter = User.objects.create(username="sam.whitfield@meridiangroup.example")

    def case(self, sender=SENDER):
        mail = Mail.objects.create(subject="s", reportedBy="r", date=timezone.now(), to="t", mail_id="m", mail_from=sender)
        case = Case.objects.create(description="", reporter=self.reporter)
        case.fileOrMail = CaseHasFileOrMail.objects.create(case=case, mail=mail)
        case.save()
        return case

    def check(self, case):
        with mails.ours():
            return CHECKS["base.seen_before"].run(from_case(case))

    def answer(self, case):
        return [(r.status, r.outputs, r.facts, r.detail) for r in self.check(case)]

    def test_the_first_mail_of_a_sender(self):
        self.assertEqual(self.answer(self.case()), [(DONE, {"earlier_cases": 0}, [], "")])

    def test_earlier_cases_of_the_same_sender_only(self):
        self.case()
        self.case()
        self.case("someone.else@northwind-supplies.example")
        case = self.case(SENDER.upper())  # read lower case, as the parser stores it
        self.case()  # reported later: not an earlier one
        self.assertEqual(self.answer(case), [(DONE, {"earlier_cases": 2}, [], "")])

    def test_no_stored_sender(self):
        self.case("")
        self.assertEqual(self.answer(self.case("")), [(NO_DATA, {}, [], "no sender")])

    def test_a_count_that_cannot_be_read_fails(self):
        with mock.patch("workflows.material._earlier_cases", side_effect=ValueError(SENDER)):
            self.assertEqual(self.answer(self.case()), [(FAILED, {}, [], "ValueError")])

    def test_a_mail_file_is_skipped(self):
        with mails.ours():
            results = CHECKS["base.seen_before"].run(from_bytes(mails.plain()))
        self.assertEqual([(r.status, r.detail) for r in results], [(SKIPPED, "no earlier cases for a mail file")])

    def test_the_verdict_does_not_depend_on_it(self):
        def verdict(case):
            with mails.ours(), mock.patch("workflows.material.mail_archive_for", return_value=object()), \
                    mock.patch("workflows.material.read_eml", return_value=mails.plain()):
                record = execute(load("mail"), from_case(case))
            seen = next(s for s in record.steps if s.block == "seen_before").results[0].outputs
            v = record.verdict
            return seen["earlier_cases"], (v.level, v.score, v.points, v.rule)

        first, last = self.case(), [self.case() for _ in range(3)][-1]
        (none, alone), (three, known) = verdict(first), verdict(last)
        self.assertEqual((none, three), (0, 3))
        self.assertEqual(alone, known)
