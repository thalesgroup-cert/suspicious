"""The reassessment block of the live summary: what the re-analysis of finalised cases found."""
from django.test import TestCase
from django.utils import timezone

from case_handler.models import CaseRecheck, CaseVerdict, record_verdict
from dashboard.dash_utils.regional import summarise
from dashboard.tests_regional import make_case, make_user, utc


def recheck(case, stage, **outcome):
    return CaseRecheck.objects.create(case=case, stage=stage, due_at=timezone.now(), state="done", outcome=outcome)


class ReassessmentBlockTests(TestCase):
    def setUp(self):
        self.user = make_user("ra@meridian.example", ["AU"])
        self.when = utc(2026, 10, 12)

    def block(self):
        return summarise(10, 2026, None)["reassessment"]

    def test_an_empty_month_has_zeros_and_no_list(self):
        make_case(self.user, self.when)
        self.assertEqual(self.block(), {"rechecked": 0, "would_change": 0, "escalated": 0, "recent": []})

    def test_cases_are_counted_once_however_many_stages_ran(self):
        case = make_case(self.user, self.when)
        recheck(case, 1, changed=False)
        recheck(case, 2, changed=True)
        other = make_case(self.user, self.when)
        recheck(other, 1, changed=False)
        CaseRecheck.objects.create(case=make_case(self.user, self.when), stage=1, due_at=timezone.now(), state="running")
        self.assertEqual(self.block()["rechecked"], 2)  # a running recheck is not a finding yet
        self.assertEqual(self.block()["would_change"], 1)

    def test_an_applied_escalation_is_listed_newest_first_with_its_previous_verdict(self):
        first = make_case(self.user, self.when, results="Safe")
        second = make_case(self.user, self.when, results="Suspicious")
        for case, now in ((first, "Dangerous"), (second, "Dangerous")):
            record_verdict(case)
            case.results = now
            record_verdict(case, CaseVerdict.Reason.RECHECK, {"previous": "Safe" if case is first else "Suspicious"})
        block = self.block()
        self.assertEqual(block["escalated"], 2)
        self.assertEqual([r["case_id"] for r in block["recent"]], [second.pk, first.pk])
        self.assertEqual((block["recent"][1]["previous"], block["recent"][1]["now"]), ("Safe", "Dangerous"))

    def test_only_the_months_cases_count(self):
        case = make_case(self.user, utc(2026, 9, 3))
        recheck(case, 1, changed=True)
        self.assertEqual(self.block()["rechecked"], 0)

    def test_the_list_is_capped(self):
        case = make_case(self.user, self.when)
        for _ in range(15):
            record_verdict(case, CaseVerdict.Reason.RECHECK, {"previous": "Safe"})
        block = self.block()
        self.assertEqual((block["escalated"], len(block["recent"])), (1, 10))
