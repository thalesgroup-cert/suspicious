from datetime import timedelta
from unittest.mock import MagicMock, patch

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from case_handler import ai_recovery
from case_handler.lifecycle import LifecycleState
from case_handler.models import Case, CaseHasFileOrMail, CaseVerdict, Result, record_verdict
from cortex_job.cortex_utils.cortex_and_job_management import ai_analyzer_name
from cortex_job.models import Analyzer, CaseAnalyzerJob
from file_process.models import File
from hash_process.models import Hash
from mail_feeder.models import Mail, MailArchive


def config(**values):
    return lambda key, default=None: values.get(key.rsplit(".", 1)[-1], default)


def make_case(n, *, with_file=True, **fields):
    user = get_user_model().objects.get_or_create(username="air_u")[0]
    defaults = dict(description="", reporter=user, lifecycle_state=LifecycleState.FINALIZED, results=Result.INCONCLUSIVE,
                    results_ai=Result.INCONCLUSIVE, finalized_at=timezone.now() - timedelta(hours=2))
    case = Case.objects.create(**{**defaults, **fields})
    mail = Mail.objects.create(subject="s", reportedBy="r", date=timezone.now(), to="t", mail_id=f"air-{n}")
    case.fileOrMail = CaseHasFileOrMail.objects.create(case=case, mail=mail)
    case.save()
    archive = File.objects.create(linked_hash=Hash.objects.create(value=f"{n:02x}" * 32), file_path=f"a{n}.tar.gz",
                                  tmp_path="", other_names="") if with_file else None
    MailArchive.objects.create(mail=mail, archive=archive)
    return case


def ai_job(case, status, n, *, completed_ago=None, created_ago=None):
    analyzer = Analyzer.objects.get_or_create(name=ai_analyzer_name(), defaults={"analyzer_cortex_id": "ai-test"})[0]
    row = CaseAnalyzerJob.objects.create(case=case, cortex_job_id=f"ai_model-{case.pk}-{n}", analyzer=analyzer, status=status,
                                         completed_at=None if status in CaseAnalyzerJob.PENDING_STATUSES else timezone.now())
    if completed_ago is not None:
        CaseAnalyzerJob.objects.filter(pk=row.pk).update(completed_at=timezone.now() - completed_ago)
    if created_ago is not None:
        CaseAnalyzerJob.objects.filter(pk=row.pk).update(created_at=timezone.now() - created_ago)
    return CaseAnalyzerJob.objects.get(pk=row.pk)


class SettingsTests(SimpleTestCase):
    def test_mode_defaults_to_off_and_ignores_junk(self):
        for raw, want in ((None, "off"), ("bogus", "off"), ("LOG", "log"), ("on", "on")):
            with patch.object(ai_recovery, "get_config", config(ai_recovery_mode=raw)):
                self.assertEqual(ai_recovery.mode(), want)

    def test_window_falls_back_on_junk(self):
        with patch.object(ai_recovery, "get_config", config(ai_recovery_days="x")):
            self.assertEqual(ai_recovery.window(), timedelta(days=3))
        with patch.object(ai_recovery, "get_config", config(ai_recovery_days=1)):
            self.assertEqual(ai_recovery.window(), timedelta(days=1))


class SkipReasonTests(TestCase):
    def test_a_finalised_mail_that_lost_its_ai_to_a_failure_is_retried(self):
        case = make_case(1)
        self.assertEqual(ai_recovery.skip_reason(case), "")  # no AI job ever ran
        ai_job(case, "Failure", 1, completed_ago=timedelta(hours=2), created_ago=timedelta(hours=2))
        self.assertEqual(ai_recovery.skip_reason(case), "")

    def test_who_is_left_alone(self):
        cases = {
            "not-finalised": make_case(2, lifecycle_state=LifecycleState.ANALYZING),
            "ai-not-missing": make_case(3, results=Result.DANGEROUS),
            "ai-not-missing-2": make_case(4, results_ai=Result.DANGEROUS),
            "decided-by-a-person": make_case(5, reviewed_at=timezone.now()),
            "decided-by-a-person-2": make_case(6, challenged_result=Result.DANGEROUS),
            "no-archive": make_case(7, with_file=False),
        }
        for reason, case in cases.items():
            self.assertEqual(ai_recovery.skip_reason(case), reason.rsplit("-2", 1)[0], reason)

    def test_a_case_with_an_assessment_has_its_ai(self):
        case = make_case(8)
        with patch("ai_model.mailinfo.has_assessment", return_value=True):
            self.assertEqual(ai_recovery.skip_reason(case), "has-assessment")

    def test_the_ledger_decides_between_in_flight_answered_attempts_and_backoff(self):
        flying = make_case(9)
        ai_job(flying, "InProgress", 1)
        self.assertEqual(ai_recovery.skip_reason(flying), "in-flight")
        answered = make_case(10)
        ai_job(answered, "Success", 1, completed_ago=timedelta(hours=2), created_ago=timedelta(hours=2))
        self.assertEqual(ai_recovery.skip_reason(answered), "ai-answered")
        spent = make_case(11)
        for i in range(ai_recovery.MAX_ATTEMPTS):
            ai_job(spent, "Failure", i, completed_ago=timedelta(hours=5), created_ago=timedelta(hours=5))
        self.assertEqual(ai_recovery.skip_reason(spent), "attempts")
        fresh = make_case(12)
        ai_job(fresh, "Failure", 1)  # failed just now: wait
        self.assertEqual(ai_recovery.skip_reason(fresh), "backoff")

    def test_the_wait_grows_with_the_attempts(self):
        case = make_case(13)
        for i in range(2):
            ai_job(case, "Failure", i, completed_ago=timedelta(minutes=20), created_ago=timedelta(minutes=40))
        # two attempts: 30 minutes; the last ended 20 minutes ago
        self.assertEqual(ai_recovery.skip_reason(case), "backoff")
        CaseAnalyzerJob.objects.filter(case=case).update(completed_at=timezone.now() - timedelta(minutes=35))
        self.assertEqual(ai_recovery.skip_reason(case), "")


class ReadyTests(SimpleTestCase):
    def test_the_connector_must_be_enabled_and_its_server_answer(self):
        for enabled, ok, want in (([], True, False), (["ai_model"], False, False), (["ai_model"], True, True)):
            with patch("connectors.engines.enabled_engines", return_value=enabled), \
                    patch("connectors.registry.registry.instantiate") as inst:
                inst.return_value.health_check.return_value = MagicMock(ok=ok, detail="x")
                self.assertEqual(ai_recovery.ai_ready()[0], want)


class StartTests(TestCase):
    def setUp(self):
        self.cases = [make_case(20 + i) for i in range(3)]

    def run_start(self, mode, ready=(True, ""), dispatch=None):
        dispatch = dispatch or MagicMock(return_value=["ai_model-x"])
        with patch.object(ai_recovery, "get_config", config(ai_recovery_mode=mode)), \
                patch.object(ai_recovery, "ai_ready", return_value=ready), \
                patch("ai_model.mailinfo.dispatch_mail_ai", dispatch):
            return ai_recovery.start(), dispatch

    def test_off_does_nothing(self):
        counts, dispatch = self.run_start("off")
        self.assertEqual(counts, {"mode": "off"})
        dispatch.assert_not_called()

    def test_log_only_counts(self):
        counts, dispatch = self.run_start("log")
        self.assertEqual((counts["eligible"], counts["started"]), (3, 0))
        dispatch.assert_not_called()

    def test_on_hands_every_eligible_mail_to_the_ai_once_the_server_is_ready(self):
        counts, dispatch = self.run_start("on")
        self.assertEqual((counts["eligible"], counts["started"]), (3, 3))
        self.assertEqual({c.args[0].pk for c in dispatch.call_args_list}, {c.pk for c in self.cases})

    def test_a_server_that_does_not_answer_costs_no_attempt(self):
        counts, dispatch = self.run_start("on", ready=(False, "down"))
        self.assertTrue(counts["not_ready"])
        dispatch.assert_not_called()

    def test_one_failing_case_does_not_stop_the_others(self):
        calls = []

        def flaky(case):
            calls.append(case.pk)
            if len(calls) == 1:
                raise RuntimeError("boom")
            return ["ai_model-y"]

        counts, _ = self.run_start("on", dispatch=MagicMock(side_effect=flaky))
        self.assertEqual((len(calls), counts["started"]), (3, 2))

    def test_a_case_outside_the_window_or_already_in_flight_is_not_taken(self):
        old = make_case(30, finalized_at=timezone.now() - timedelta(days=10))
        busy = make_case(31)
        ai_job(busy, "InProgress", 1)
        counts, dispatch = self.run_start("on")
        taken = {c.args[0].pk for c in dispatch.call_args_list}
        self.assertNotIn(old.pk, taken)
        self.assertNotIn(busy.pk, taken)
        self.assertEqual(counts["started"], 3)


class SettleTests(TestCase):
    def setUp(self):
        cache.clear()
        self.case = make_case(40)
        record_verdict(self.case)  # the verdict the case finalised with
        CaseVerdict.objects.filter(case=self.case).update(at=timezone.now() - timedelta(hours=1))

    def settle(self, new_result=None, emit=None):
        emitted = emit or MagicMock()

        def get_report(case):
            if new_result:
                Case.objects.filter(pk=case.pk).update(results=new_result)

        with patch("score_process.scoring.cortex_analyzers.reports.CortexAnalyzerReports.get_report", side_effect=get_report), \
                patch("connectors.dispatch.emit", emitted):
            counts = ai_recovery.settle()
        return counts, emitted

    def test_an_answer_after_the_latest_verdict_is_scored_recorded_and_announced_when_it_changed(self):
        row = ai_job(self.case, "Success", 1)
        counts, emit = self.settle(Result.SAFE)
        self.assertEqual((counts["applied"], counts["changed"]), (1, 1))
        verdict = self.case.verdicts.get(reason="recovery")
        self.assertEqual((verdict.results, verdict.sources), ("Safe", {"ai_job": row.cortex_job_id, "previous": "Inconclusive"}))
        self.assertEqual(emit.call_args.args[0], "case_reassessed")
        self.assertEqual(emit.call_args.kwargs["previous_results"], "Inconclusive")

    def test_an_answer_that_changes_nothing_is_recorded_but_not_announced(self):
        ai_job(self.case, "Success", 1)
        counts, emit = self.settle()
        self.assertEqual((counts["applied"], counts["changed"]), (1, 0))
        emit.assert_not_called()
        self.assertEqual(self.case.verdicts.filter(reason="recovery").count(), 1)

    def test_an_answer_is_scored_once(self):
        ai_job(self.case, "Success", 1)
        self.settle(Result.SAFE)
        counts, emit = self.settle(Result.SUSPICIOUS)
        self.assertEqual(counts["applied"], 0)
        emit.assert_not_called()

    def test_an_answer_that_a_verdict_already_covers_is_left_alone(self):
        ai_job(self.case, "Success", 1, created_ago=timedelta(hours=3))  # before the latest verdict (1 h ago)
        counts, _ = self.settle(Result.SAFE)
        self.assertEqual(counts["applied"], 0)

    def test_failed_and_unfinished_jobs_are_not_answers(self):
        ai_job(self.case, "Failure", 1)
        ai_job(self.case, "InProgress", 2)
        counts, _ = self.settle(Result.SAFE)
        self.assertEqual(counts["applied"], 0)

    def test_a_case_being_scored_elsewhere_waits_for_the_next_tick(self):
        ai_job(self.case, "Success", 1)
        cache.set(f"case_update_lock:{self.case.pk}", 1, timeout=60)
        counts, _ = self.settle(Result.SAFE)
        cache.delete(f"case_update_lock:{self.case.pk}")
        self.assertEqual((counts["busy"], counts["applied"]), (1, 0))
        counts, _ = self.settle(Result.SAFE)
        self.assertEqual(counts["applied"], 1)

    def test_a_case_without_any_verdict_row_uses_its_first_finalisation(self):
        old = make_case(41, finalized_at=timezone.now() - timedelta(hours=5))
        ai_job(old, "Success", 1, created_ago=timedelta(hours=1))
        ai_job(old, "Success", 2, created_ago=timedelta(hours=9))  # before it finalised: the first analysis
        counts, _ = self.settle(Result.SAFE)
        self.assertEqual(counts["applied"], 1)
        self.assertEqual(old.verdicts.filter(reason="recovery").count(), 1)


class RunTests(TestCase):
    def test_settling_runs_even_when_the_mode_is_off(self):
        with patch.object(ai_recovery, "get_config", config()), \
                patch.object(ai_recovery, "settle", return_value={"applied": 0}) as settle:
            result = ai_recovery.run()
        self.assertEqual(result["start"], {"mode": "off"})
        settle.assert_called_once()

    def test_the_beat_task_is_scheduled(self):
        from django.conf import settings

        self.assertEqual(settings.CELERY_BEAT_SCHEDULE["recover-missing-ai"]["task"], "tasp.tasks.recover_missing_ai")


class RescoreTests(TestCase):
    def test_a_failure_rolls_back_and_is_reported(self):
        from case_handler.reassess import rescore

        case = make_case(50)
        with patch("score_process.scoring.cortex_analyzers.reports.CortexAnalyzerReports.get_report",
                   side_effect=RuntimeError("boom")), patch("connectors.dispatch.emit") as emit:
            result = rescore(case, CaseVerdict.Reason.RECOVERY, {}, announce=lambda b, a: True)
        self.assertEqual(result, {"applied": False, "apply_error": "RuntimeError"})
        emit.assert_not_called()
        self.assertEqual(case.verdicts.count(), 0)
        self.assertIsNone(cache.get(f"case_update_lock:{case.pk}"))  # the lock is released
