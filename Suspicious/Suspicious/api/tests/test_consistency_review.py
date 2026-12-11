"""The mail_consistency review list: what the connector recorded in the last weeks, and an Admin or CERT verdict on each."""
from datetime import timedelta

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.test import TestCase
from django.utils import timezone
from rest_framework.test import APIClient

from case_handler.models import Case, CaseHasFileOrMail
from connectors.engines import MAIL_CONSISTENCY_ANALYZER
from connectors.models import ConsistencyReview
from cortex_job.models import Analyzer, AnalyzerReport, CaseAnalyzerJob
from mail_feeder.models import Mail
from profiles.roles import sync_role_permissions

LIST = "/api/settings/consistency-review/"


def facts(*pairs):
    return {"results": [{"threat": "the sender does not fit the conversation", "mode": "log", "points": sum(p for _, p in pairs),
                         "facts": [{"key": k, "group": "identity", "points": p, "reason": f"{k} reason"} for k, p in pairs],
                         "notes": []}]}


class ReviewTestCase(TestCase):
    @classmethod
    def setUpTestData(cls):
        sync_role_permissions()
        U = get_user_model()
        cls.cert = U.objects.create_user("cert_r", password="x")
        cls.cert.groups.add(Group.objects.get_or_create(name="CERT")[0])
        cls.reporter = U.objects.create_user("plain_r", password="x")
        cls.analyzer = Analyzer.objects.create(name=MAIL_CONSISTENCY_ANALYZER, analyzer_cortex_id="mail_consistency:x", source="mail_consistency")

    def client_as(self, user=None):
        c = APIClient()
        if user:
            c.force_authenticate(user)
        return c

    def case_with(self, subject="Re: budget", sender="a@x.example", recorded=(("thread_lookalike", 8),), age_days=0, job_id=None):
        mail = Mail.objects.create(subject=subject, mail_from=sender, date=timezone.now())
        case = Case.objects.create(status="Finalized", description="", reporter=self.reporter)
        case.fileOrMail = CaseHasFileOrMail.objects.create(case=case, mail=mail)
        case.save(update_fields=["fileOrMail"])
        self.report(case, recorded, age_days, job_id)
        return case

    def report(self, case, recorded, age_days=0, job_id=None):
        job_id = job_id or f"mail-consistency-{case.pk}-{AnalyzerReport.objects.count()}"
        rep = AnalyzerReport.objects.create(cortex_job_id=job_id, type="mail_archive", analyzer=self.analyzer, status="Success", level="info",
                                            confidence=0, score=0, report_summary={}, report_taxonomy={}, report_full=facts(*recorded))
        job = CaseAnalyzerJob.objects.create(case=case, cortex_job_id=job_id, analyzer=self.analyzer, analyzer_report=rep)
        CaseAnalyzerJob.objects.filter(pk=job.pk).update(created_at=timezone.now() - timedelta(days=age_days))
        return rep


class ListAccessTest(ReviewTestCase):
    def test_anonymous_gets_401_and_a_plain_user_403(self):
        self.assertEqual(self.client_as().get(LIST).status_code, 401)
        self.assertEqual(self.client_as(self.reporter).get(LIST).status_code, 403)

    def test_admin_or_cert_can_read(self):
        self.assertEqual(self.client_as(self.cert).get(LIST).status_code, 200)


class ListContentTest(ReviewTestCase):
    def get(self, query=""):
        return self.client_as(self.cert).get(LIST + query).json()

    def test_a_case_shows_its_recorded_facts_sender_and_subject(self):
        case = self.case_with(subject="Re: invoice", sender="boss@lookalike.example", recorded=(("thread_lookalike", 8), ("display_name_of_employee", 4)))
        row = self.get()["results"][0]
        self.assertEqual((row["case_id"], row["subject"], row["sender"], row["points"]), (case.pk, "Re: invoice", "boss@lookalike.example", 12))
        self.assertEqual([f["key"] for f in row["facts"]], ["thread_lookalike", "display_name_of_employee"])
        self.assertEqual(row["facts"][0]["reason"], "thread_lookalike reason")
        self.assertIsNone(row["review"])

    def test_newest_first_and_the_window_is_28_days_by_default(self):
        old = self.case_with(age_days=40)
        recent = self.case_with(age_days=1)
        newest = self.case_with(age_days=0)
        data = self.get()
        self.assertEqual([r["case_id"] for r in data["results"]], [newest.pk, recent.pk])
        self.assertNotIn(old.pk, [r["case_id"] for r in data["results"]])
        self.assertEqual(data["days"], 28)
        self.assertEqual([r["case_id"] for r in self.get("?days=60")["results"]], [newest.pk, recent.pk, old.pk])

    def test_days_must_be_a_whole_number_from_1_to_90(self):
        for bad in ("0", "91", "abc", "-3", "2.5"):
            with self.subTest(days=bad):
                self.assertEqual(self.client_as(self.cert).get(LIST + f"?days={bad}").status_code, 400)

    def test_a_case_with_two_reports_appears_once_with_the_latest(self):
        case = self.case_with(recorded=(("thread_lookalike", 8),), age_days=2)
        self.report(case, (("fake_history", 6),), age_days=0)
        rows = self.get()["results"]
        self.assertEqual(len(rows), 1)
        self.assertEqual([f["key"] for f in rows[0]["facts"]], ["fake_history"])

    def test_other_analyzers_and_cases_without_a_report_are_not_listed(self):
        other = Analyzer.objects.create(name="Other_Analyzer", analyzer_cortex_id="o:x", source="cortex")
        case = self.case_with()
        rep = AnalyzerReport.objects.create(cortex_job_id="o-1", type="mail_archive", analyzer=other, status="Success", level="info",
                                            confidence=0, score=0, report_summary={}, report_taxonomy={}, report_full=facts(("x", 1)))
        CaseAnalyzerJob.objects.create(case=case, cortex_job_id="o-1", analyzer=other, analyzer_report=rep)
        Case.objects.create(status="Finalized", description="", reporter=self.reporter)
        self.assertEqual([r["case_id"] for r in self.get()["results"]], [case.pk])

    def test_a_report_with_a_malformed_body_is_listed_without_facts_and_does_not_break_the_list(self):
        case = self.case_with()
        AnalyzerReport.objects.filter(case_jobs__case=case).update(report_full={"unexpected": True})
        row = self.get()["results"][0]
        self.assertEqual((row["case_id"], row["facts"], row["points"]), (case.pk, [], 0))

    def test_the_counts_cover_the_whole_window(self):
        a, b, c, d = (self.case_with(subject=f"s{i}") for i in range(4))
        self.client_as(self.cert).put(f"{LIST}{a.pk}/", {"verdict": "false_alarm"}, format="json")
        self.client_as(self.cert).put(f"{LIST}{b.pk}/", {"verdict": "false_alarm"}, format="json")
        self.client_as(self.cert).put(f"{LIST}{c.pk}/", {"verdict": "confirmed"}, format="json")
        counts = self.get()["counts"]
        self.assertEqual(counts, {"total": 4, "false_alarm": 2, "confirmed": 1, "unreviewed": 1})


class QueryCostTest(ReviewTestCase):
    def count_queries(self, n):
        for i in range(n):
            case = self.case_with(subject=f"q{i}")
            ConsistencyReview.objects.create(case=case, verdict="confirmed", reviewer=self.cert)
        from django.db import connection
        from django.test.utils import CaptureQueriesContext
        with CaptureQueriesContext(connection) as ctx:
            self.assertEqual(self.client_as(self.cert).get(LIST).status_code, 200)
        return len(ctx)

    def test_the_list_costs_the_same_number_of_queries_for_more_cases(self):
        few = self.count_queries(3)
        more = self.count_queries(27) - 0  # 30 cases now
        self.assertLessEqual(more, few + 1)


class MarkTest(ReviewTestCase):
    def put(self, case, body, user=None):
        return self.client_as(user or self.cert).put(f"{LIST}{case.pk}/", body, format="json")

    def test_a_verdict_is_stored_with_who_and_when_and_shown_in_the_list(self):
        case = self.case_with()
        r = self.put(case, {"verdict": "false_alarm"})
        self.assertEqual(r.status_code, 200)
        row = ConsistencyReview.objects.get(case=case)
        self.assertEqual((row.verdict, row.reviewer), ("false_alarm", self.cert))
        shown = self.client_as(self.cert).get(LIST).json()["results"][0]["review"]
        self.assertEqual((shown["verdict"], shown["reviewer"]), ("false_alarm", "cert_r"))

    def test_the_verdict_can_be_changed_and_cleared(self):
        case = self.case_with()
        self.put(case, {"verdict": "false_alarm"})
        self.put(case, {"verdict": "confirmed"})
        self.assertEqual(ConsistencyReview.objects.get(case=case).verdict, "confirmed")
        self.assertEqual(self.put(case, {"verdict": None}).status_code, 200)
        self.assertFalse(ConsistencyReview.objects.filter(case=case).exists())
        self.assertEqual(self.put(case, {"verdict": None}).status_code, 200)  # clearing nothing is not an error

    def test_bad_input_and_unknown_cases_are_refused(self):
        case = self.case_with()
        for body in ({}, {"verdict": "maybe"}, {"verdict": 1}, {"verdict": ""}):
            with self.subTest(body=body):
                self.assertEqual(self.put(case, body).status_code, 400)
        self.assertEqual(self.client_as(self.cert).put(f"{LIST}999999/", {"verdict": "confirmed"}, format="json").status_code, 404)

    def test_a_case_with_no_recorded_facts_cannot_be_marked(self):
        bare = Case.objects.create(status="Finalized", description="", reporter=self.reporter)
        self.assertEqual(self.put(bare, {"verdict": "confirmed"}).status_code, 404)
        self.assertFalse(ConsistencyReview.objects.exists())

    def test_only_admin_or_cert_can_mark(self):
        case = self.case_with()
        self.assertEqual(self.put(case, {"verdict": "confirmed"}, user=self.reporter).status_code, 403)
        self.assertEqual(self.client_as().put(f"{LIST}{case.pk}/", {"verdict": "confirmed"}, format="json").status_code, 401)
        self.assertFalse(ConsistencyReview.objects.exists())

    def test_a_deleted_case_takes_its_verdict_with_it(self):
        case = self.case_with()
        self.put(case, {"verdict": "confirmed"})
        case.delete()
        self.assertFalse(ConsistencyReview.objects.exists())
