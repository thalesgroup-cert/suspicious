from datetime import timedelta
from unittest.mock import MagicMock, patch

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils import timezone

from case_handler import recheck
from case_handler.lifecycle import LifecycleState
from case_handler.models import Case, CaseHasNonFileIocs, CaseRecheck, Result
from cortex_job.models import Analyzer, CaseAnalyzerJob
from ip_process.models import IP


def config(**values):
    """get_config stand-in: the given recheck settings, the default for the rest."""
    return lambda key, default=None: values.get(key.rsplit(".", 1)[-1], default)


def make_case(n, results=Result.SAFE, lifecycle=LifecycleState.FINALIZED, with_ip=True, **fields):
    user = get_user_model().objects.get_or_create(username="rc_u")[0]
    case = Case.objects.create(description="", reporter=user, results=results, lifecycle_state=lifecycle, **fields)
    if with_ip:
        ip = IP.objects.create(address=f"203.0.113.{n}")
        case.nonFileIocs = CaseHasNonFileIocs.objects.create(case=case, ip=ip)
        case.save()
    return case


class SettingsTests(TestCase):
    def test_mode_defaults_to_off_and_ignores_a_bad_value(self):
        with patch.object(recheck, "get_config", config()):
            self.assertEqual(recheck.mode(), "off")
        with patch.object(recheck, "get_config", config(recheck_mode="bogus")):
            self.assertEqual(recheck.mode(), "off")
        with patch.object(recheck, "get_config", config(recheck_mode="enforce")):
            self.assertEqual(recheck.mode(), "enforce")
        with patch.object(recheck, "get_config", config(recheck_mode="LOG")):
            self.assertEqual(recheck.mode(), "log")

    def test_stages_are_sorted_unique_capped_and_fall_back_on_junk(self):
        with patch.object(recheck, "get_config", config(recheck_stages_hours=[72, 1, 1, 24])):
            self.assertEqual(recheck.stages_hours(), [1.0, 24.0, 72.0])
        with patch.object(recheck, "get_config", config(recheck_stages_hours=[1, 2, 3, 4, 5, 6, 7])):
            self.assertEqual(len(recheck.stages_hours()), recheck.MAX_STAGES)
        for junk in ("x", [0, -1], None, [None]):
            with patch.object(recheck, "get_config", config(recheck_stages_hours=junk)):
                self.assertEqual(recheck.stages_hours(), [1.0, 24.0, 72.0])


class PlanTests(TestCase):
    def test_nothing_is_planned_while_the_mode_is_off(self):
        case = make_case(1)
        with patch.object(recheck, "get_config", config()):
            self.assertEqual(recheck.plan(case), [])
        self.assertEqual(CaseRecheck.objects.count(), 0)

    def test_log_mode_plans_one_row_per_stage_once(self):
        case = make_case(2)
        before = timezone.now()
        with patch.object(recheck, "get_config", config(recheck_mode="log")):
            rows = recheck.plan(case)
            self.assertEqual(recheck.plan(case), [])  # a redo finalises the same case again
        self.assertEqual([r.stage for r in rows], [1, 2, 3])
        hours = [(r.due_at - before).total_seconds() / 3600 for r in rows]
        for got, want in zip(hours, (1, 24, 72)):
            self.assertAlmostEqual(got, want, delta=0.1)
        self.assertEqual(CaseRecheck.objects.filter(case=case).count(), 3)

    def test_who_is_not_rechecked(self):
        cases = {
            "dangerous": make_case(3, results=Result.DANGEROUS),
            "allow-listed": make_case(4, results=Result.ALLOW_LISTED),
            "exercise": make_case(5, is_exercise=True),
            "contested": make_case(6, lifecycle=LifecycleState.CONTESTED),
            "still analysing": make_case(7, lifecycle=LifecycleState.ANALYZING),
            "no observables": make_case(8, with_ip=False),
            "reviewed by an analyst": make_case(22, reviewed_at=timezone.now()),
            "challenged": make_case(23, challenged_result=Result.DANGEROUS),
        }
        with patch.object(recheck, "get_config", config(recheck_mode="log")):
            for name, case in cases.items():
                self.assertTrue(recheck.skip_reason(case), name)
                self.assertEqual(recheck.plan(case), [], name)
        self.assertEqual(CaseRecheck.objects.count(), 0)

    def test_planning_never_breaks_finalisation(self):
        case = make_case(9)
        with patch.object(recheck, "plan", side_effect=RuntimeError("boom")):
            recheck.plan_safely(case)  # does not raise


def due_row(case, stage=1, minutes=-5, **fields):
    return CaseRecheck.objects.create(case=case, stage=stage, due_at=timezone.now() + timedelta(minutes=minutes), **fields)


def fake_dispatch(case_analyzer="RcAbuse"):
    """engines.dispatch stand-in that files one ledger row per call, as an engine does."""
    def run(obj, data_type, case, *, force=False):
        analyzer = Analyzer.objects.get_or_create(name=case_analyzer, defaults={"analyzer_cortex_id": case_analyzer})[0]
        job_id = f"rc-{case.pk}-{obj.pk}-{CaseAnalyzerJob.objects.count()}"
        CaseAnalyzerJob.objects.create(case=case, cortex_job_id=job_id, analyzer=analyzer, status="InProgress")
        return [job_id]
    return MagicMock(side_effect=run)


class StartDueTests(TestCase):
    def test_a_due_row_is_started_forced_and_its_ledger_rows_are_tagged(self):
        case = make_case(10)
        row, later = due_row(case), due_row(case, stage=2, minutes=60)
        dispatch = fake_dispatch()
        with patch.object(recheck, "get_config", config(recheck_mode="log")), \
                patch("connectors.engines.dispatch", dispatch):
            counts = recheck.start_due()
        self.assertEqual(counts, {"started": 1, "skipped": 0, "capped": 0})
        row.refresh_from_db(), later.refresh_from_db()
        self.assertEqual((row.state, later.state), ("running", "planned"))
        self.assertIsNotNone(row.started_at)
        self.assertTrue(dispatch.call_args.kwargs["force"])
        self.assertEqual(CaseAnalyzerJob.objects.filter(recheck=row).count(), 1)

    def test_nothing_starts_while_the_mode_is_off(self):
        row = due_row(make_case(11))
        with patch.object(recheck, "get_config", config()):
            self.assertEqual(recheck.start_due(), {"mode": "off"})
        row.refresh_from_db()
        self.assertEqual(row.state, "planned")

    def test_the_daily_cap_leaves_the_row_planned_for_the_next_tick(self):
        row = due_row(make_case(12))
        with patch.object(recheck, "get_config", config(recheck_mode="log", recheck_daily_cap=0)), \
                patch("connectors.engines.dispatch", fake_dispatch()) as dispatch:
            self.assertEqual(recheck.start_due()["capped"], 1)
        dispatch.assert_not_called()
        row.refresh_from_db()
        self.assertEqual(row.state, "planned")

    def test_the_cap_counts_the_analyzer_jobs_started_in_the_last_day(self):
        analyzer = Analyzer.objects.create(name="RcCap", analyzer_cortex_id="RcCap")
        recent = due_row(make_case(14), state="done", started_at=timezone.now() - timedelta(hours=2))
        old = due_row(make_case(15), state="done", started_at=timezone.now() - timedelta(days=2))
        for row, n in ((recent, 3), (old, 5)):
            for i in range(n):
                CaseAnalyzerJob.objects.create(case=row.case, cortex_job_id=f"cap-{row.pk}-{i}", analyzer=analyzer,
                                               status="Success", recheck=row)
        self.assertEqual(recheck._jobs_last_day(), 3)

    def test_a_recheck_that_fits_the_cap_may_overshoot_it_but_a_second_waits(self):
        first, second = due_row(make_case(18)), due_row(make_case(19))
        dispatch = fake_dispatch()
        with patch.object(recheck, "get_config", config(recheck_mode="log", recheck_daily_cap=1)), \
                patch("connectors.engines.dispatch", dispatch):
            counts = recheck.start_due()
        self.assertEqual((counts["started"], counts["capped"]), (1, 1))
        first.refresh_from_db(), second.refresh_from_db()
        self.assertEqual((first.state, second.state), ("running", "planned"))

    def test_when_several_stages_are_due_only_the_latest_runs(self):
        case = make_case(21)
        stage1, stage2, stage3 = due_row(case, 1, -30), due_row(case, 2, -20), due_row(case, 3, -10)
        dispatch = fake_dispatch()
        with patch.object(recheck, "get_config", config(recheck_mode="log")), patch("connectors.engines.dispatch", dispatch):
            counts = recheck.start_due()
        self.assertEqual((counts["started"], counts["skipped"]), (1, 2))
        for row in (stage1, stage2, stage3):
            row.refresh_from_db()
        self.assertEqual((stage1.state, stage1.outcome["reason"]), ("skipped", "superseded"))
        self.assertEqual((stage2.state, stage3.state), ("skipped", "running"))
        self.assertEqual(dispatch.call_count, 1)

    def test_a_case_that_became_dangerous_meanwhile_is_skipped(self):
        case = make_case(16, results=Result.DANGEROUS)
        row = due_row(case)
        with patch.object(recheck, "get_config", config(recheck_mode="log")), \
                patch("connectors.engines.dispatch", fake_dispatch()) as dispatch:
            self.assertEqual(recheck.start_due()["skipped"], 1)
        dispatch.assert_not_called()
        row.refresh_from_db()
        self.assertEqual((row.state, row.outcome["reason"]), ("skipped", "verdict-dangerous"))

    def test_an_engine_that_starts_nothing_skips_the_row(self):
        row = due_row(make_case(17))
        with patch.object(recheck, "get_config", config(recheck_mode="log")), \
                patch("connectors.engines.dispatch", MagicMock(return_value=[])):
            self.assertEqual(recheck.start_due()["skipped"], 1)
        row.refresh_from_db()
        self.assertEqual((row.state, row.outcome["reason"]), ("skipped", "no-jobs"))


class SettleTests(TestCase):
    def setUp(self):
        self.case = make_case(20, results=Result.SAFE, final_score=1.0)
        self.row = due_row(self.case, state="running", started_at=timezone.now())
        self.analyzer = Analyzer.objects.create(name="RcSettle", analyzer_cortex_id="RcSettle")

    def job(self, status):
        return CaseAnalyzerJob.objects.create(
            case=self.case, cortex_job_id=f"s-{status}", analyzer=self.analyzer, status=status, recheck=self.row)

    def test_a_row_with_open_jobs_waits_and_its_jobs_are_refreshed(self):
        self.job("InProgress")
        with patch("cortex_job.cortex_utils.cortex_and_job_management.CortexJobManager.update_single_job") as refresh:
            counts = recheck.settle_running()
        self.assertEqual(counts, {"done": 0, "waiting": 1})
        refresh.assert_called_once()
        self.row.refresh_from_db()
        self.assertEqual(self.row.state, "running")

    def test_a_finished_row_records_what_the_verdict_would_be_and_changes_nothing(self):
        self.job("Success")
        with patch.object(recheck, "get_config", config(recheck_mode="log")), \
                patch.object(recheck, "_would_be", return_value={"results": "Dangerous", "score": 9.0}):
            self.assertEqual(recheck.settle_running()["done"], 1)
        self.row.refresh_from_db()
        self.case.refresh_from_db()
        self.assertEqual(self.row.state, "done")
        self.assertTrue(self.row.outcome["changed"])
        self.assertEqual((self.row.outcome["before"]["results"], self.row.outcome["after"]["results"]), ("Safe", "Dangerous"))
        self.assertEqual((self.case.results, self.case.final_score), ("Safe", 1.0))
        self.assertEqual(self.case.verdicts.count(), 0)

    def test_an_unchanged_verdict_and_a_failed_replay_are_not_a_change(self):
        self.job("Success")
        with patch.object(recheck, "get_config", config(recheck_mode="log")), \
                patch.object(recheck, "_would_be", return_value={"results": "Safe", "score": 1.0}):
            recheck.settle_running()
        self.row.refresh_from_db()
        self.assertFalse(self.row.outcome["changed"])
        self.row.state = "running"
        self.row.save()
        with patch.object(recheck, "get_config", config(recheck_mode="log")), \
                patch.object(recheck, "_would_be", return_value={"error": "x"}):
            recheck.settle_running()
        self.row.refresh_from_db()
        self.assertFalse(self.row.outcome["changed"])


class WiringTests(TestCase):
    def test_finalisation_plans_the_rechecks_and_run_does_both_halves(self):
        from cortex_job.cortex_utils.reconciliation import reconcile_case_core

        case = make_case(30, lifecycle=LifecycleState.ANALYZING, dispatched_at=timezone.now())
        with patch.object(recheck, "get_config", config(recheck_mode="log")), \
                patch("cortex_job.cortex_utils.reconciliation.ingest_derived_observables", return_value=0), \
                patch("cortex_job.cortex_utils.reconciliation.finalise"):
            reconcile_case_core(case)
        self.assertEqual(CaseRecheck.objects.filter(case=case).count(), 3)
        with patch.object(recheck, "start_due", return_value={"a": 1}), patch.object(recheck, "settle_running", return_value={"b": 2}):
            self.assertEqual(recheck.run(), {"start": {"a": 1}, "settle": {"b": 2}})

    def test_the_beat_task_is_scheduled(self):
        from django.conf import settings

        self.assertEqual(settings.CELERY_BEAT_SCHEDULE["run-rechecks"]["task"], "tasp.tasks.run_rechecks")


class EngineForceTests(TestCase):
    def test_a_forced_start_uses_start_forced_when_the_engine_has_one(self):
        from connectors import engines

        entry = MagicMock(id="A", name="A")
        entry.name = "A"
        plain = MagicMock(spec=["start"])
        plain.start.return_value = None
        engines._start(plain, "x", entry, "v", "ip", "v", make_case(40), True)
        plain.start.assert_called_once()  # no start_forced: the normal start

        forced = MagicMock(spec=["start", "start_forced"])
        forced.start_forced.return_value = None
        engines._start(forced, "x", entry, "v", "ip", "v", make_case(41), True)
        forced.start_forced.assert_called_once()
        forced.start.assert_not_called()

        normal = MagicMock(spec=["start", "start_forced"])
        normal.start.return_value = None
        engines._start(normal, "x", entry, "v", "ip", "v", make_case(42))
        normal.start.assert_called_once()
        normal.start_forced.assert_not_called()

    def test_the_cortex_connector_asks_for_force_only_when_forced(self):
        from connectors.base import CatalogEntry
        from connectors.contrib.cortex.connector import CortexConnector

        connector = CortexConnector({})
        api = MagicMock()
        api.analyzers.run_by_name.return_value = MagicMock(id="job1")
        entry = CatalogEntry("a", "An_Analyzer", ())
        with patch.object(CortexConnector, "_api", return_value=api):
            connector.start(entry, "ip", "203.0.113.1")
            self.assertEqual(api.analyzers.run_by_name.call_args.kwargs, {})
            connector.start_forced(entry, "ip", "203.0.113.1")
            self.assertEqual(api.analyzers.run_by_name.call_args.kwargs, {"force": 1})


class EscalationTests(TestCase):
    def test_only_a_rise_to_suspicious_or_dangerous_counts(self):
        yes = [("Safe", "Suspicious"), ("Safe", "Dangerous"), ("Inconclusive", "Dangerous"), ("Suspicious", "Dangerous"),
               ("Inconclusive", "Suspicious")]
        no = [("Safe", "Inconclusive"), ("Dangerous", "Safe"), ("Suspicious", "Safe"), ("Safe", "Safe"),
              ("Suspicious", "Suspicious"), ("Dangerous", "Suspicious"), ("Safe", "Failure")]
        for before, after in yes:
            self.assertTrue(recheck.is_escalation(before, after), (before, after))
        for before, after in no:
            self.assertFalse(recheck.is_escalation(before, after), (before, after))


class EnforceTests(TestCase):
    def setUp(self):
        self.case = make_case(50, results=Result.SAFE, final_score=1.0)
        self.row = due_row(self.case, state="running", started_at=timezone.now())
        self.analyzer = Analyzer.objects.create(name="RcEnforce", analyzer_cortex_id="RcEnforce")
        CaseAnalyzerJob.objects.create(case=self.case, cortex_job_id="e1", analyzer=self.analyzer,
                                       status="Success", recheck=self.row)

    def settle(self, mode, after, rescore=None):
        def get_report(case):
            Case.objects.filter(pk=case.pk).update(results=rescore or after["results"], final_score=9.0)

        with patch.object(recheck, "get_config", config(recheck_mode=mode)), \
                patch.object(recheck, "_would_be", return_value=after), \
                patch("score_process.scoring.cortex_analyzers.reports.CortexAnalyzerReports.get_report",
                      side_effect=get_report) as scored, \
                patch("connectors.dispatch.emit") as emit:
            recheck.settle_running()
        self.row.refresh_from_db()
        self.case.refresh_from_db()
        return scored, emit

    def test_an_escalation_is_applied_recorded_and_announced_in_enforce_mode(self):
        scored, emit = self.settle("enforce", {"results": "Dangerous", "score": 9.0})
        scored.assert_called_once()
        self.assertEqual((self.case.results, self.case.final_score), ("Dangerous", 9.0))
        verdict = self.case.verdicts.get()
        self.assertEqual((verdict.reason, verdict.results), ("recheck", "Dangerous"))
        self.assertEqual(verdict.sources, {"recheck": self.row.pk, "stage": 1, "previous": "Safe"})
        self.assertEqual(emit.call_args.args[0], "case_reassessed")
        self.assertEqual(emit.call_args.kwargs["previous_results"], "Safe")
        self.assertTrue(self.row.outcome["applied"])

    def test_log_mode_applies_nothing(self):
        scored, emit = self.settle("log", {"results": "Dangerous", "score": 9.0})
        scored.assert_not_called()
        emit.assert_not_called()
        self.assertEqual((self.case.results, self.case.verdicts.count()), ("Safe", 0))
        self.assertTrue(self.row.outcome["changed"])
        self.assertNotIn("applied", self.row.outcome)

    def test_a_downgrade_and_a_mild_rise_are_never_applied(self):
        for before, after in (("Suspicious", "Safe"), ("Safe", "Inconclusive")):
            Case.objects.filter(pk=self.case.pk).update(results=before)
            self.row.state = "running"
            self.row.save()
            scored, emit = self.settle("enforce", {"results": after, "score": 1.0})
            scored.assert_not_called()
            emit.assert_not_called()
            self.assertEqual(self.case.results, before)

    def test_a_case_an_analyst_reviewed_meanwhile_is_left_alone(self):
        Case.objects.filter(pk=self.case.pk).update(reviewed_at=timezone.now())
        scored, emit = self.settle("enforce", {"results": "Dangerous", "score": 9.0})
        scored.assert_not_called()
        emit.assert_not_called()

    def test_a_busy_case_is_not_applied_and_says_so(self):
        from django.core.cache import cache

        cache.set(f"case_update_lock:{self.case.pk}", 1, timeout=60)
        try:
            scored, emit = self.settle("enforce", {"results": "Dangerous", "score": 9.0})
        finally:
            cache.delete(f"case_update_lock:{self.case.pk}")
        scored.assert_not_called()
        self.assertEqual(self.row.outcome["apply_error"], "busy")

    def test_a_scoring_failure_leaves_the_case_as_it_was(self):
        with patch.object(recheck, "get_config", config(recheck_mode="enforce")), \
                patch.object(recheck, "_would_be", return_value={"results": "Dangerous", "score": 9.0}), \
                patch("score_process.scoring.cortex_analyzers.reports.CortexAnalyzerReports.get_report",
                      side_effect=RuntimeError("boom")), patch("connectors.dispatch.emit") as emit:
            recheck.settle_running()
        self.row.refresh_from_db()
        self.case.refresh_from_db()
        emit.assert_not_called()
        self.assertEqual((self.case.results, self.case.verdicts.count()), ("Safe", 0))
        self.assertEqual((self.row.state, self.row.outcome["apply_error"]), ("done", "RuntimeError"))
