import io
import re
from datetime import timedelta
from email.message import EmailMessage
from unittest import mock

from celery.exceptions import SoftTimeLimitExceeded
from django.apps import apps
from django.conf import settings
from django.core import mail as django_mail
from django.core.cache import cache
from django.db import OperationalError, connection
from django.db.models import F
from django.test import TestCase
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from case_handler.lifecycle import LifecycleState, transition
from case_handler.models import Case, CaseHasFileOrMail
from common.storage import FakeObjectStore
from connectors.contrib.ai_model.tests.test_connector import make_mail_case
from cortex_job.cortex_utils.reconciliation import reconcile_case_core
from cortex_job.models import Analyzer, AnalyzerReport, CaseAnalyzerJob
from file_process.models import File
from hash_process.models import Hash
from mail_feeder.models import ArtifactIsUrl, MailArtifact
from settings.models import RuntimeConfig
from url_process.models import URL
from workflows import compare, tasks
from workflows.checks import CHECKS, DONE, Check, CheckResult
from workflows.facts import Fact
from workflows.material import Item
from workflows.models import WorkflowRun, WorkflowStep, WorkflowVersion
from workflows.starter import current_version

BODY = "Please settle the March invoice before Friday, the account changed."
LINKS = ("https://northwind-supplies.example/pay", "https://northwind-supplies.example/invoices")


def set_mode(value):
    RuntimeConfig.objects.update_or_create(scope="backend", key="workflows.mode.mail", defaults={"value": value})


def stored_mail():
    msg = EmailMessage()
    msg["From"] = "Jean Dupont <jean.dupont@northwind-supplies.example>"
    msg["To"] = "sam.whitfield@meridiangroup.example"
    msg["Subject"] = "Invoice 8841"
    msg.set_content(f"{BODY}\n{LINKS[0]}\n{LINKS[1]}\n")
    return msg.as_bytes()


def everything_else():
    """Every row of every table but the workflows' own."""
    return {m._meta.label: list(m._base_manager.order_by("pk").values())
            for m in apps.get_models(include_auto_created=True)
            if m._meta.app_label != "workflows" and m._meta.managed}


WRITE = re.compile(r'\s*(?:INSERT(?: OR \w+)? INTO|REPLACE INTO|UPDATE|DELETE FROM)\s+["`]?(\w+)', re.I)


class Base(TestCase):
    def setUp(self):
        cache.clear()
        self.addCleanup(cache.clear)
        store = FakeObjectStore()
        store.ensure_bucket("b")
        store.put("b", "m1/mail.eml", io.BytesIO(stored_mail()))
        for target, value in (("get_store", store), ("find_mail_prefix", ("b", "m1/"))):
            patcher = mock.patch(f"connectors.contrib.attachment_checks.source.{target}", return_value=value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def mail_case(self):
        case, archive = make_mail_case()
        analyzer = Analyzer.objects.create(name="Urlhaus", analyzer_cortex_id="u1")
        for n, address in enumerate(LINKS):
            url = URL.objects.create(address=address)
            artifact = MailArtifact.objects.create(mail=archive.mail, artifact_type="URL")
            artifact.artifactIsUrl = ArtifactIsUrl.objects.create(url=url, artifact=artifact)
            artifact.save()
            report = AnalyzerReport.objects.create(
                cortex_job_id=f"j{n}", type="url", status="Success", analyzer=analyzer, url=url, level="safe",
                confidence=1, score=0, report_summary={}, report_taxonomy={}, report_full={})
            CaseAnalyzerJob.objects.create(case=case, cortex_job_id=f"j{n}", analyzer=analyzer,
                                           analyzer_report=report, status="Success")
        transition(case, LifecycleState.ANALYZING)
        return case

    def start(self, case):
        with self.captureOnCommitCallbacks(execute=True):
            compare.start_safely(case)

    def waiting_run(self, case=None, **fields):
        """A run whose task never arrived."""
        set_mode("compare")
        with self.captureOnCommitCallbacks(execute=False):
            compare.start_safely(case or self.mail_case())
        run = WorkflowRun.objects.get()
        if fields:
            WorkflowRun.objects.filter(pk=run.pk).update(**fields)
        return run


def long_ago():
    return timezone.now() - timedelta(minutes=11)


class ModeTests(Base):
    def test_off_by_default_and_decide_is_refused(self):
        case = self.mail_case()
        self.assertEqual(compare.mode("mail"), "off")
        self.start(case)
        set_mode("decide")
        with self.assertLogs("workflows", "WARNING"):
            self.start(case)
        self.assertEqual(WorkflowRun.objects.count(), 0)
        set_mode("compare")
        self.assertEqual(compare.mode("mail"), "compare")

    def test_file_and_ioc_cases_get_no_run(self):
        set_mode("compare")
        from case_handler.tests.test_recheck import make_case
        ioc = make_case(1)
        file_case = Case.objects.create(description="", reporter=ioc.reporter)
        file = File.objects.create(linked_hash=Hash.objects.create(value="f1"), tmp_path="a.bin")
        file_case.fileOrMail = CaseHasFileOrMail.objects.create(case=file_case, file=file)
        file_case.save()
        for case in (ioc, file_case):
            self.start(case)
        self.assertEqual(WorkflowRun.objects.count(), 0)


    def test_off_costs_the_finalisation_no_query(self):
        case = self.mail_case()
        compare.mode("mail")  # the setting is cached, as on a busy worker
        with mock.patch("score_process.replay.road_of") as road, self.assertNumQueries(0):
            compare.start_safely(case)
        road.assert_not_called()


class FinalisationTests(Base):
    def test_finalising_a_mail_case_leaves_one_finished_run(self):
        set_mode("compare")
        case = self.mail_case()
        with self.captureOnCommitCallbacks(execute=True):
            reconcile_case_core(case)
        case.refresh_from_db()
        run = WorkflowRun.objects.get()
        self.assertEqual((run.state, run.attempts, run.mode, run.current_result), ("done", 1, "compare", case.results))
        self.assertTrue(run.level and run.rule and run.reason and run.finished_at)
        links = run.steps.filter(block="links")
        self.assertEqual(sorted(s.item for s in links), sorted(LINKS))
        self.assertEqual({(s.item_type, s.status) for s in links}, {("link", "done")})
        self.assertEqual(len({s.position for s in links}), 1)
        self.assertEqual(list(run.steps.filter(block="reputation", item_type="link").values_list("status", flat=True)),
                         ["done", "done"])
        stored = str(list(run.steps.values())) + run.reason
        self.assertNotIn("settle the March invoice", stored)

    def test_a_second_analysis_makes_a_second_run(self):
        set_mode("compare")
        case = self.mail_case()
        for _ in range(2):
            with self.captureOnCommitCallbacks(execute=True):
                reconcile_case_core(case)
            transition(case, LifecycleState.ANALYZING)
        self.assertEqual(list(WorkflowRun.objects.values_list("state", flat=True)), ["done", "done"])

    def test_compare_changes_nothing_else(self):
        set_mode("compare")
        case = self.mail_case()
        with self.captureOnCommitCallbacks(execute=False):  # finalised for real, its run not started yet
            reconcile_case_core(case)
        WorkflowRun.objects.all().delete()
        case.refresh_from_db()
        before, sent = everything_else(), len(django_mail.outbox)
        with mock.patch("connectors.dispatch.emit") as emit, mock.patch("connectors.engines.dispatch") as dispatch, \
                mock.patch("socket.socket.connect") as connect, CaptureQueriesContext(connection) as queries:
            self.start(case)
        written = [m.group(1) for q in queries.captured_queries if (m := WRITE.match(q["sql"]))]
        self.assertIn("workflows_workflowstep", written)
        self.assertEqual([t for t in written if not t.startswith("workflows_")], [])
        self.assertEqual(WorkflowRun.objects.get().state, "done")
        self.assertEqual(everything_else(), before)
        self.assertEqual(len(django_mail.outbox), sent)
        for called in (emit, dispatch, connect):
            called.assert_not_called()

    def test_a_failure_to_start_does_not_break_finalisation(self):
        set_mode("compare")
        case = self.mail_case()
        with mock.patch("workflows.starter.current_version", side_effect=RuntimeError("boom")), \
                mock.patch("cortex_job.cortex_utils.reconciliation.emit_connector_event") as emit, \
                self.assertLogs("workflows", "ERROR"):
            reconcile_case_core(case)
        case.refresh_from_db()
        self.assertEqual(case.lifecycle_state, LifecycleState.FINALIZED)
        emit.assert_called_once_with("case_finalised", case)
        self.assertEqual(WorkflowRun.objects.count(), 0)

    def test_a_broker_that_is_down_leaves_the_run_waiting(self):
        set_mode("compare")
        with mock.patch.object(tasks.run_workflow, "apply_async", side_effect=OSError), \
                self.assertLogs("workflows", "WARNING"):
            self.start(self.mail_case())
        self.assertEqual(WorkflowRun.objects.get().state, "pending")

    def test_a_tasks_module_that_cannot_be_imported_leaves_the_run_waiting(self):
        set_mode("compare")
        case = self.mail_case()
        with mock.patch.dict("sys.modules", {"workflows.tasks": None}), self.assertLogs("workflows", "WARNING"):
            self.start(case)
        self.assertEqual(WorkflowRun.objects.get().state, "pending")


class TaskTests(Base):
    def test_a_redelivered_task_changes_nothing(self):
        run = self.waiting_run()
        tasks.run_workflow(run.pk)
        first = (WorkflowRun.objects.values().get(), list(WorkflowStep.objects.order_by("pk").values()))
        tasks.run_workflow(run.pk)
        self.assertEqual((WorkflowRun.objects.values().get(), list(WorkflowStep.objects.order_by("pk").values())), first)

    def test_a_dead_worker_is_picked_up_and_gives_up_after_three(self):
        run = self.waiting_run(state="running", started_at=timezone.now(), attempts=1)
        WorkflowStep.objects.create(run=run, position=99, block="leftover", label="leftover")
        tasks.sweep_runs()
        tasks.run_workflow(run.pk)
        run.refresh_from_db()
        self.assertEqual((run.state, run.attempts), ("running", 1))  # it may still be alive
        WorkflowRun.objects.update(started_at=long_ago())
        with self.captureOnCommitCallbacks(execute=True):
            tasks.sweep_runs()
        run.refresh_from_db()
        self.assertEqual((run.state, run.attempts), ("done", 2))
        self.assertFalse(run.steps.filter(block="leftover").exists())

        WorkflowRun.objects.update(state="pending", attempts=0, created_at=long_ago())
        with mock.patch("workflows.runner.execute", side_effect=RuntimeError("dies")):
            for _ in range(3):
                with self.assertLogs("workflows", "WARNING"):
                    tasks.sweep_runs()
                WorkflowRun.objects.update(started_at=long_ago())
            tasks.sweep_runs()
        run.refresh_from_db()
        self.assertEqual((run.state, run.attempts, run.reason), ("failed", 3, "gave up after 3 attempts"))

    def test_a_run_still_pending_is_queued_only_after_ten_minutes(self):
        run = self.waiting_run()
        with mock.patch.object(tasks.run_workflow, "apply_async") as queued:
            tasks.sweep_runs()
            queued.assert_not_called()
            WorkflowRun.objects.update(created_at=long_ago())
            tasks.sweep_runs()
        queued.assert_called_once_with(args=[run.pk], retry=False)

    def test_a_run_nobody_picks_up_ends_after_an_hour(self):
        run = self.waiting_run(created_at=timezone.now() - timedelta(minutes=61))
        with mock.patch.object(tasks.run_workflow, "apply_async") as queued:
            tasks.sweep_runs()
        queued.assert_not_called()
        run.refresh_from_db()
        self.assertEqual((run.state, run.reason), ("failed", "never picked up"))
        self.assertIsNotNone(run.finished_at)

    def test_a_stale_run_no_worker_takes_again_ends_after_an_hour(self):
        hour_old = timezone.now() - timedelta(minutes=61)
        run = self.waiting_run(state="running", started_at=hour_old, created_at=hour_old, attempts=1)
        with mock.patch.object(tasks.run_workflow, "apply_async") as queued:
            tasks.sweep_runs()
        queued.assert_not_called()
        run.refresh_from_db()
        self.assertEqual((run.state, run.reason), ("failed", "never picked up"))
        self.assertIsNotNone(run.finished_at)
        # an old run a worker claimed just now is left to it
        WorkflowRun.objects.update(state="running", started_at=timezone.now())
        tasks.sweep_runs()
        run.refresh_from_db()
        self.assertEqual(run.state, "running")

    def test_the_soft_time_limit_ends_the_attempt_and_queues_the_next_at_once(self):
        case = self.mail_case()
        # inside one item, inside a check and while the case's mail is read: none of them may swallow it
        for target in ("workflows.checks._link", "workflows.checks.collect_signals", "workflows.material.read_eml",
                       "connectors.contrib.attachment_checks.source.get_store",
                       "workflows.material.case_items", "workflows.material.get_deny_listed_domains_set"):
            WorkflowRun.objects.all().delete()
            run = self.waiting_run(case)
            with self.subTest(target), mock.patch(target, side_effect=SoftTimeLimitExceeded()), \
                    self.assertLogs("workflows", "WARNING"):
                tasks.run_workflow(run.pk)  # queued again at once (eager here), three attempts in all
            run.refresh_from_db()
            self.assertEqual((run.state, run.attempts, run.reason, run.steps.count()),
                             ("failed", 3, "ran out of time", 0))

    def test_a_soft_time_limit_leaves_a_run_another_worker_claimed_alone(self):
        run = self.waiting_run()

        def claimed_elsewhere(*args):
            WorkflowRun.objects.filter(pk=run.pk).update(attempts=F("attempts") + 1)
            raise SoftTimeLimitExceeded()

        with mock.patch("workflows.runner.execute", side_effect=claimed_elsewhere), \
                mock.patch.object(tasks.run_workflow, "apply_async") as queued:
            tasks.run_workflow(run.pk)
        queued.assert_not_called()
        run.refresh_from_db()
        self.assertEqual((run.state, run.attempts), ("running", 2))

    def test_a_run_queued_again_after_the_soft_limit_is_not_taken_as_never_picked_up(self):
        run = self.waiting_run(created_at=timezone.now() - timedelta(minutes=50))
        with mock.patch("workflows.runner.execute", side_effect=SoftTimeLimitExceeded()), \
                mock.patch.object(tasks.run_workflow, "apply_async") as queued, self.assertLogs("workflows", "WARNING"):
            tasks.run_workflow(run.pk)
        queued.assert_called_once()
        run.refresh_from_db()
        self.assertEqual(run.state, "pending")
        self.assertGreater(run.created_at, timezone.now() - timedelta(minutes=1))
        with mock.patch.object(tasks.run_workflow, "apply_async"), \
                mock.patch("django.utils.timezone.now", return_value=timezone.now() + timedelta(minutes=20)):
            tasks.sweep_runs()
        run.refresh_from_db()
        self.assertEqual(run.state, "pending")

    def test_switched_off_while_runs_wait(self):
        run = self.waiting_run()
        set_mode("off")
        for task, args in ((tasks.sweep_runs, ()), (tasks.run_workflow, (run.pk,))):
            WorkflowRun.objects.update(state="pending", reason="")
            task(*args)
            run.refresh_from_db()
            self.assertEqual((run.state, run.reason), ("failed", "compare mode was switched off"))
            self.assertIsNotNone(run.finished_at)

    def test_a_stored_definition_that_is_not_valid_ends_inconclusive_with_its_reason(self):
        run = self.waiting_run()
        WorkflowVersion.objects.filter(pk=run.version_id).update(definition={})
        tasks.run_workflow(run.pk)
        run.refresh_from_db()
        self.assertEqual((run.state, run.level, run.rule, run.attempts), ("done", "Inconclusive", "invalid-workflow", 1))
        self.assertIn("not valid", run.reason)
        self.assertEqual(run.steps.count(), 0)

    def test_a_case_deleted_before_the_task_runs(self):
        run = self.waiting_run()
        Case.objects.all().delete()
        tasks.run_workflow(run.pk)
        self.assertEqual(WorkflowRun.objects.count(), 0)

    def test_a_case_deleted_while_the_run_is_walking(self):
        from workflows.runner import execute

        def delete_then_run(*args, **kwargs):
            Case.objects.all().delete()
            return execute(*args, **kwargs)

        run = self.waiting_run()
        with mock.patch("workflows.runner.execute", side_effect=delete_then_run):
            tasks.run_workflow(run.pk)
        self.assertEqual((WorkflowRun.objects.count(), WorkflowStep.objects.count()), (0, 0))

    def test_stored_text_is_cut_to_its_column_and_has_no_lone_surrogate(self):
        bad = "\ud800"

        def long(m):
            return [CheckResult(DONE, item=Item("t" * 50, bad + "i" * 900), outputs={"worst": bad + "w"},
                                facts=[Fact("k", "g", 1, bad + "n")], detail=bad + "d" * 900)]

        run = self.waiting_run()
        # the runner runs only the base and connector layers, so the long layer name needs to be let through
        from workflows import runner
        walk = runner.execute
        with mock.patch.dict(CHECKS, {"base.links": Check("base.links", "Links", "y" * 50, {}, long)}), \
                mock.patch("workflows.runner.execute",
                           side_effect=lambda d, m: walk(d, m, layers=("base", "connector", "y" * 50))):
            tasks.run_workflow(run.pk)
        row = run.steps.get(block="links")
        self.assertEqual((len(row.layer), len(row.item_type), row.item, row.detail),
                         (20, 20, "i" * 300, "d" * 300))
        self.assertEqual((row.outputs, row.facts[0]["note"]), ({"worst": "w"}, "n"))

    def test_the_tasks_are_bounded_and_the_sweep_is_scheduled(self):
        task = tasks.run_workflow
        self.assertEqual((task.acks_late, task.reject_on_worker_lost, task.soft_time_limit, task.time_limit,
                          task.ignore_result), (True, True, 300, 330, True))
        entry = settings.CELERY_BEAT_SCHEDULE["sweep-workflow-runs"]
        self.assertEqual((entry["task"], entry["schedule"]), (tasks.sweep_runs.name, 300.0))


class RetentionTests(Base):
    def runs(self, case, *states, days_old=200):
        version = current_version("mail")
        made = [WorkflowRun.objects.create(case=case, version=version, mode="compare", state=state) for state in states]
        WorkflowRun.objects.filter(pk__in=[r.pk for r in made]).update(created_at=timezone.now() - timedelta(days=days_old))
        return made

    def test_finished_runs_past_the_retention_go_with_their_steps(self):
        case = self.mail_case()
        old_done, old_failed, old_pending, old_running = self.runs(case, "done", "failed", "pending", "running")
        recent, = self.runs(case, "done", days_old=179)
        WorkflowStep.objects.create(run=old_done, position=0, block="lists", label="Lists")
        WorkflowStep.objects.create(run=recent, position=0, block="lists", label="Lists")
        tasks.delete_old_runs()
        self.assertEqual(set(WorkflowRun.objects.values_list("pk", flat=True)), {old_pending.pk, old_running.pk, recent.pk})
        self.assertEqual(list(WorkflowStep.objects.values_list("run_id", flat=True)), [recent.pk])

    def test_the_retention_is_read_from_the_setting(self):
        case = self.mail_case()
        old, = self.runs(case, "done", days_old=31)
        RuntimeConfig.objects.create(scope="backend", key="workflows.retention_days", value=60)
        tasks.delete_old_runs()
        self.assertTrue(WorkflowRun.objects.filter(pk=old.pk).exists())
        RuntimeConfig.objects.filter(key="workflows.retention_days").update(value=30)
        cache.clear()
        tasks.delete_old_runs()
        self.assertFalse(WorkflowRun.objects.filter(pk=old.pk).exists())

    def test_zero_or_a_value_that_is_not_a_whole_number_keeps_every_run(self):
        case = self.mail_case()
        old, = self.runs(case, "done", days_old=5_000)
        for value in (0, -1, "180", 1.5, True, [180], {"days": 1}):
            with self.subTest(value):
                RuntimeConfig.objects.update_or_create(scope="backend", key="workflows.retention_days",
                                                       defaults={"value": value})
                cache.clear()
                tasks.delete_old_runs()
                self.assertTrue(WorkflowRun.objects.filter(pk=old.pk).exists())

    def test_a_large_backlog_goes_in_batches(self):
        case = self.mail_case()
        self.runs(case, *["done"] * 5)
        with mock.patch.object(compare, "DELETE_BATCH", 2), CaptureQueriesContext(connection) as queries:
            tasks.delete_old_runs()
        self.assertEqual(WorkflowRun.objects.count(), 0)
        deletes = [q["sql"] for q in queries.captured_queries if WRITE.match(q["sql"])
                   and WRITE.match(q["sql"]).group(1) == "workflows_workflowrun"]
        self.assertEqual(len(deletes), 3)

    def test_the_cleanup_is_scheduled(self):
        entry = settings.CELERY_BEAT_SCHEDULE["delete-old-workflow-runs"]
        self.assertEqual(entry["task"], tasks.delete_old_runs.name)
        self.assertEqual((tasks.delete_old_runs.max_retries, tasks.delete_old_runs.acks_late), (3, True))

    def test_a_failed_cleanup_is_tried_again(self):
        with mock.patch.object(compare, "delete_old_runs", side_effect=OperationalError("gone")), \
                mock.patch.object(tasks.delete_old_runs, "retry", side_effect=RuntimeError("retried")) as retry, \
                self.assertRaisesMessage(RuntimeError, "retried"):
            tasks.delete_old_runs()
        retry.assert_called_once()
