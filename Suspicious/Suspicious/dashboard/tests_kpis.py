"""Triage KPIs of the live summary: how fast and how hands-free (dashboard/dash_utils/regional.py::_kpis)."""
from datetime import timedelta

from django.test import TestCase

from case_handler.models import Campaign, CampaignMember, Case, Status
from dashboard.dash_utils.regional import _spread, summarise
from dashboard.tests_regional import make_case, make_user, utc

OCT5 = utc(2026, 10, 5, 10)


def finalised(case, after_seconds):
    case.refresh_from_db()  # make_case forces creation_date with an update
    Case.objects.filter(pk=case.pk).update(finalized_at=case.creation_date + timedelta(seconds=after_seconds))
    return case


class SpreadTest(TestCase):
    def test_median_and_p90_in_whole_seconds(self):
        self.assertEqual(_spread([]), {"median": None, "p90": None, "n": 0})
        self.assertEqual(_spread([60]), {"median": 60, "p90": 60, "n": 1})
        self.assertEqual(_spread([10, 20, 30, 40]), {"median": 25, "p90": 40, "n": 4})
        self.assertEqual(_spread(list(range(1, 11)))["p90"], 9)  # nearest rank: 9th of 10


class KpiTests(TestCase):
    def setUp(self):
        self.user = make_user("kpi@meridian.example", ["AU", "APAC"])
        self.analyst = make_user("analyst@meridian.example", ["CERT"])

    def kpis(self, month=10):
        return summarise(month, 2026, None)["triage"]

    def test_a_month_without_cases_has_nothing_to_measure(self):
        k = self.kpis()
        self.assertEqual(k["time_to_verdict"], {"median": None, "p90": None, "n": 0})
        self.assertEqual((k["finished"], k["handled_without_analyst"], k["challenged"]), (0, 0, 0))
        self.assertEqual(k["campaigns"], {"count": 0, "largest": 0, "cases": 0})

    def test_time_to_verdict_counts_finished_cases_with_a_finalisation_time(self):
        for secs in (30, 60, 90):
            finalised(make_case(self.user, OCT5, results="Safe"), secs)
        finalised(make_case(self.user, OCT5, results="Failure"), 5)           # analysis failed: not a verdict
        make_case(self.user, OCT5, results="Safe")                             # never finalised
        finalised(make_case(self.user, OCT5, status=Status.TODO), 7)           # still running
        k = self.kpis()["time_to_verdict"]
        self.assertEqual((k["median"], k["p90"], k["n"]), (60, 90, 3))

    def test_time_to_report_uses_the_mail_date_within_thirty_days_only(self):
        for hours in (1, 3, 5):
            make_case(self.user, OCT5, kind="MAIL").fileOrMail.mail.__class__.objects.filter(
                pk=Case.objects.latest("pk").fileOrMail.mail_id).update(date=OCT5 - timedelta(hours=hours))
        old = make_case(self.user, OCT5, kind="MAIL")
        old.fileOrMail.mail.__class__.objects.filter(pk=old.fileOrMail.mail_id).update(date=OCT5 - timedelta(days=45))
        future = make_case(self.user, OCT5, kind="MAIL")
        future.fileOrMail.mail.__class__.objects.filter(pk=future.fileOrMail.mail_id).update(date=OCT5 + timedelta(hours=2))
        make_case(self.user, OCT5, kind="URL")  # not a mail
        k = self.kpis()["time_to_report"]
        self.assertEqual((k["median"], k["n"]), (3 * 3600, 3))

    def test_hands_free_challenged_and_edited(self):
        make_case(self.user, OCT5, results="Safe")                              # nobody touched it
        make_case(self.user, OCT5, results="Safe")
        edited = make_case(self.user, OCT5, results="Dangerous")
        Case.objects.filter(pk=edited.pk).update(last_update_by=self.analyst)
        challenged = make_case(self.user, OCT5, status=Status.CHALLENGED, results="Safe")
        Case.objects.filter(pk=challenged.pk).update(is_challenged=True)
        make_case(self.user, OCT5, status=Status.ONGOING)                       # running: not counted
        k = self.kpis()
        self.assertEqual((k["finished"], k["handled_without_analyst"], k["challenged"]), (4, 2, 1))

    def test_campaign_reach_counts_the_cases_of_the_month(self):
        a, b = Campaign.objects.create(), Campaign.objects.create()
        in_a = [make_case(self.user, OCT5) for _ in range(3)]
        in_b = make_case(self.user, OCT5)
        make_case(self.user, OCT5)  # in no campaign
        for case in in_a:
            CampaignMember.objects.create(campaign=a, case=case)
        CampaignMember.objects.create(campaign=b, case=in_b)
        self.assertEqual(self.kpis()["campaigns"], {"count": 2, "largest": 3, "cases": 4})

    def test_the_previous_month_carries_its_own_kpis(self):
        finalised(make_case(self.user, utc(2026, 9, 10, 10), results="Safe"), 120)
        finalised(make_case(self.user, OCT5, results="Safe"), 30)
        s = summarise(10, 2026, None)
        self.assertEqual(s["previous"]["triage"]["time_to_verdict"]["median"], 120)
        self.assertEqual(s["triage"]["time_to_verdict"]["median"], 30)

    def test_the_scope_restricts_the_kpis_too(self):
        au = make_user("au@meridian.example", ["AU", "APAC"])
        us = make_user("us@meridian.example", ["US", "NORAM"])
        finalised(make_case(au, OCT5, results="Safe"), 10)
        finalised(make_case(us, OCT5, results="Safe"), 500)
        self.assertEqual(summarise(10, 2026, ["AU"])["triage"]["time_to_verdict"]["median"], 10)
        self.assertEqual(summarise(10, 2026, None)["triage"]["time_to_verdict"]["n"], 2)
