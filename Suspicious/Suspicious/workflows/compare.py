"""Compare mode: the mail workflow runs beside today's analysis. Only the workflows_* tables are written."""
from __future__ import annotations

import logging
from dataclasses import asdict
from datetime import timedelta

from celery.exceptions import SoftTimeLimitExceeded
from django.db import transaction
from django.db.models import F, Q
from django.utils import timezone

from settings.config import get_config

from .models import WorkflowRun, WorkflowStep

logger = logging.getLogger("workflows")

OFF, COMPARE = "off", "compare"
STALE = timedelta(minutes=10)  # past the task's time limit: a run this old has no live worker
MAX_ATTEMPTS = 3
NEVER_PICKED_UP = timedelta(hours=1)  # a task no worker takes adds no attempt: queueing it again has to end
SWEEP_BATCH = 200
SWITCHED_OFF = "compare mode was switched off"
RETENTION_DAYS = 180  # workflows.retention_days when it is not set
DELETE_BATCH = 1_000  # runs per delete: a large backlog never holds a long lock

# The rest of the app is imported where it is used: finalisation imports this module.


def mode(subject: str) -> str:
    value = str(get_config(f"workflows.mode.{subject}", OFF) or OFF).lower()
    if value not in (OFF, COMPARE):
        logger.warning("workflows.mode.%s: %r is not a mode, taken as off", subject, value[:20])
        return OFF
    return value


def start_safely(case) -> None:
    """For the finalisation path: it must never break it."""
    try:
        from score_process.replay import road_of

        from .starter import running_version

        if mode("mail") != COMPARE or road_of(case) != "mail":  # off costs no query
            return
        with transaction.atomic():  # a savepoint: a failed write leaves the caller's transaction usable
            run = WorkflowRun.objects.create(case=case, version=running_version("mail"), mode=COMPARE)
            transaction.on_commit(lambda: _queue(run.pk))
    except Exception:  # noqa: BLE001
        logger.exception("could not start the compare run of case %s", getattr(case, "pk", "?"))


def _queue(run_id: int) -> None:
    try:  # the import too: this runs in the finalising transaction's commit hook
        from .tasks import run_workflow

        run_workflow.apply_async(args=[run_id], retry=False)  # no retry: a broker that is down must not hold the caller
    except Exception as exc:  # noqa: BLE001 -- the sweep queues it again
        logger.warning("workflow run %s was not queued (%s)", run_id, type(exc).__name__)


def _waiting() -> Q:
    return Q(state=WorkflowRun.State.PENDING) | Q(state=WorkflowRun.State.RUNNING, started_at__lt=timezone.now() - STALE)


def _fail(runs, reason: str) -> None:
    runs.update(state=WorkflowRun.State.FAILED, reason=reason, finished_at=timezone.now())


def run(run_id: int) -> None:
    from .material import from_case
    from .runner import execute

    mine = WorkflowRun.objects.filter(_waiting(), pk=run_id)
    if mode("mail") != COMPARE:
        _fail(mine, SWITCHED_OFF)
        return
    if not mine.filter(attempts__lt=MAX_ATTEMPTS).update(
            state=WorkflowRun.State.RUNNING, started_at=timezone.now(), attempts=F("attempts") + 1):
        return
    claimed = WorkflowRun.objects.select_related("case", "version").filter(pk=run_id).first()
    if claimed is None:
        return
    try:
        _save(claimed, execute(claimed.version.definition, from_case(claimed.case)))
    except SoftTimeLimitExceeded:
        # this worker stops here: the run goes back at once, not after STALE, unless another worker claimed it since
        mine = WorkflowRun.objects.filter(pk=run_id, state=WorkflowRun.State.RUNNING, attempts=claimed.attempts)
        _fail(mine.filter(attempts__gte=MAX_ATTEMPTS), "ran out of time")
        # created now: the sweep would take a run created long ago for one that no worker ever picked up
        if mine.update(state=WorkflowRun.State.PENDING, created_at=timezone.now()):
            logger.warning("workflow run %s ran out of time on attempt %s", run_id, claimed.attempts)
            _queue(run_id)


def _save(claimed: WorkflowRun, record) -> None:
    from case_handler.models import Case

    with transaction.atomic():
        row = WorkflowRun.objects.select_for_update().filter(
            pk=claimed.pk, state=WorkflowRun.State.RUNNING, attempts=claimed.attempts).first()
        if row is None:  # the case was deleted, or the run was claimed again
            return
        row.steps.all().delete()
        WorkflowStep.objects.bulk_create(_rows(row, record.steps))
        verdict = record.verdict
        row.state, row.finished_at = WorkflowRun.State.DONE, timezone.now()
        row.level, row.score, row.confidence = verdict.level[:20], verdict.score, verdict.confidence
        row.points, row.rule, row.reason = verdict.points, verdict.rule[:30], verdict.reason
        row.left_out = record.left_out
        row.current_result = Case.objects.filter(pk=row.case_id).values_list("results", flat=True).first() or ""
        row.save()


def _clean(value):
    from .runner import _text

    if isinstance(value, str):
        return _text(value, None)
    if isinstance(value, dict):
        return {_clean(k): _clean(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_clean(v) for v in value]
    return value


def _rows(run_row: WorkflowRun, steps):
    """One row per result; the results of one check share its position and block."""
    from .runner import _text

    for position, step in enumerate(steps):
        shared = {"run": run_row, "position": position, "block": step.block, "label": step.label,
                  "layer": _text(step.layer, 20), "way": step.way, "duration_ms": step.duration_ms}
        if not step.results:
            yield WorkflowStep(**shared)
        for result in step.results:
            item = result.item  # its type and label only: never the stored object or the full text
            yield WorkflowStep(
                **shared, status=_text(result.status, 20), detail=result.detail,
                item_type=_text(item.type, 20) if item else "", item=_text(item.label, 300) if item else "",
                outputs=_clean(result.outputs), facts=_clean([asdict(f) for f in result.facts]),
                sources=_clean([asdict(s) for s in result.sources]))


def sweep() -> None:
    """Queue again the runs nobody is working on; give up on those that used their attempts."""
    if mode("mail") != COMPARE:
        _fail(WorkflowRun.objects.filter(_waiting()), SWITCHED_OFF)
        return
    _fail(WorkflowRun.objects.filter(state=WorkflowRun.State.PENDING,
                                     created_at__lt=timezone.now() - NEVER_PICKED_UP), "never picked up")
    stale = timezone.now() - STALE
    stuck = WorkflowRun.objects.filter(Q(state=WorkflowRun.State.PENDING, created_at__lt=stale)
                                       | Q(state=WorkflowRun.State.RUNNING, started_at__lt=stale))
    _fail(stuck.filter(attempts__gte=MAX_ATTEMPTS), f"gave up after {MAX_ATTEMPTS} attempts")
    _fail(WorkflowRun.objects.filter(state=WorkflowRun.State.RUNNING,  # queued again, and no worker claimed it
                                     started_at__lt=timezone.now() - NEVER_PICKED_UP), "never picked up")
    for run_id in stuck.filter(attempts__lt=MAX_ATTEMPTS).order_by("pk").values_list("pk", flat=True)[:SWEEP_BATCH]:
        _queue(run_id)


def retention_days() -> int:
    """workflows.retention_days when it is a whole number over 0, else 0: every run is kept."""
    days = get_config("workflows.retention_days", RETENTION_DAYS)
    return days if type(days) is int and days > 0 else 0  # bool is not a number here


def delete_old_runs() -> None:
    """Delete the runs older than the retention, their steps with them, in batches. A waiting or running run stays."""
    days = retention_days()
    if not days:
        return
    old = WorkflowRun.objects.filter(created_at__lt=timezone.now() - timedelta(days=days)).exclude(
        state__in=(WorkflowRun.State.PENDING, WorkflowRun.State.RUNNING)).order_by("pk")
    while batch := list(old.values_list("pk", flat=True)[:DELETE_BATCH]):
        WorkflowRun.objects.filter(pk__in=batch).delete()
