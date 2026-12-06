"""Living verdict: re-analyse a finalised case after a delay (docs/plans/2026-12-06-living-verdict-design.md).

Planned when a case is finalised, started by a beat task, settled when its jobs are done. A recheck runs the analyzers again and
records, in ``CaseRecheck.outcome``, the verdict the case would get now. In ``log`` mode that is all: the case keeps
its verdict and no event fires. In ``enforce`` mode an escalation (to Suspicious or Dangerous, from a lower verdict) is
applied: the case is scored again for real, the verdict is written to its history and ``case_reassessed`` is emitted
(the reporter is told). A downgrade is never applied.

Settings (``get_config``): ``scoring.recheck_mode`` (``off`` by default, ``log`` or ``enforce``), ``scoring.recheck_stages_hours``
(default 1, 24, 72) and ``scoring.recheck_daily_cap`` (analyzer jobs the rechecks started in the last 24 hours,
default 2000: a recheck of a mail with many links runs dozens of jobs).
"""
from __future__ import annotations

import logging
from datetime import timedelta

from django.db import transaction
from django.utils import timezone

from case_handler.lifecycle import LifecycleState
from case_handler.models import CaseRecheck, CaseVerdict, Result
from settings.config import get_config

logger = logging.getLogger("case_handler.recheck")

MODES = ("off", "log", "enforce")
DEFAULT_STAGES_HOURS = (1, 24, 72)
DEFAULT_DAILY_CAP = 2000
MAX_STAGES = 5
BATCH = 50
# Data types whose reputation changes with time: the sandbox, the mail body and the AI vote do not.
RECHECK_TYPES = ("url", "domain", "ip", "hash")
# A case that already has one of these verdicts is not worth a second look: Dangerous cannot go up,
# and the others were decided by a person or have no verdict to move.
ELIGIBLE_RESULTS = (Result.SAFE, Result.INCONCLUSIVE, Result.SUSPICIOUS)
_RANK = {Result.SAFE: 0, Result.INCONCLUSIVE: 1, Result.SUSPICIOUS: 2, Result.DANGEROUS: 3}
ALARMING = (Result.SUSPICIOUS, Result.DANGEROUS)


def is_escalation(before: str, after: str) -> bool:
    """The verdict went up to Suspicious or Dangerous. Safe to Inconclusive is not worth a mail."""
    return after in ALARMING and _RANK.get(after, 0) > _RANK.get(before, 0)


def mode() -> str:
    value = str(get_config("scoring.recheck_mode", "off") or "off").lower()
    return value if value in MODES else "off"


def stages_hours() -> list[float]:
    raw = get_config("scoring.recheck_stages_hours", list(DEFAULT_STAGES_HOURS))
    try:
        hours = [float(h) for h in raw if float(h) > 0]
    except (TypeError, ValueError):
        hours = []
    return sorted(set(hours))[:MAX_STAGES] or list(DEFAULT_STAGES_HOURS)


def daily_cap() -> int:
    try:
        return max(0, int(get_config("scoring.recheck_daily_cap", DEFAULT_DAILY_CAP)))
    except (TypeError, ValueError):
        return DEFAULT_DAILY_CAP


def targets(case) -> list[tuple]:
    """The (instance, data_type) pairs a recheck asks the engines about, chosen as at submission."""
    from cortex_job.cortex_utils.case_targets import collect_case_targets
    from url_process.url_utils.url_planner import filter_dispatch_intents

    found = [(obj, dt) for obj, dt in collect_case_targets(case) if dt in RECHECK_TYPES]
    return list(filter_dispatch_intents(found))


def skip_reason(case) -> str:
    """Why this case is not rechecked now, or "" when it is."""
    if case.lifecycle_state != LifecycleState.FINALIZED:
        return "not-finalised"  # contested, or reopened
    if case.is_exercise:
        return "exercise"
    if case.reviewed_at is not None:
        return "reviewed"  # an analyst's decision is final
    if case.challenged_result != Result.UNCHALLENGED:
        return "challenged"
    if case.results not in ELIGIBLE_RESULTS:
        return f"verdict-{str(case.results).lower()}"
    if not targets(case):
        return "no-observables"
    return ""


def plan(case) -> list[CaseRecheck]:
    """Plan the stages of a case that was just finalised. Nothing when the mode is off, the case is not
    eligible, or it was planned before (a redo finalises the same case again)."""
    if mode() == "off" or skip_reason(case):
        return []
    now = timezone.now()
    made = []
    for stage, hours in enumerate(stages_hours(), start=1):
        row, created = CaseRecheck.objects.get_or_create(
            case=case, stage=stage, defaults={"due_at": now + timedelta(hours=hours)})
        if created:
            made.append(row)
    return made


def _jobs_last_day() -> int:
    """Analyzer jobs the rechecks started in the last 24 hours: what the daily cap counts."""
    from cortex_job.models import CaseAnalyzerJob

    return CaseAnalyzerJob.objects.filter(recheck__started_at__gte=timezone.now() - timedelta(days=1)).count()


def _finish(row: CaseRecheck, state: str, **outcome) -> None:
    row.state = state
    row.finished_at = timezone.now()
    row.outcome = {**row.outcome, **outcome}
    row.save(update_fields=["state", "finished_at", "outcome"])


def start_due(now=None) -> dict:
    """Start the planned rechecks that are due, within the daily cap. Returns counts for the log."""
    from connectors import engines
    from cortex_job.models import CaseAnalyzerJob

    if mode() == "off":
        return {"mode": "off"}
    now = now or timezone.now()
    counts = {"started": 0, "skipped": 0, "capped": 0}
    room = daily_cap() - _jobs_last_day()  # a recheck may overshoot by its own jobs, never by a second one
    with transaction.atomic():
        due = list(CaseRecheck.objects.select_for_update(skip_locked=True)
                   .filter(state=CaseRecheck.State.PLANNED, due_at__lte=now)
                   .select_related("case").order_by("due_at")[:BATCH])
        # After an outage several stages of one case can be due together: only the latest runs, an
        # earlier one would repeat the same analysis a moment before.
        latest = {}
        for row in due:
            latest[row.case_id] = max(row.stage, latest.get(row.case_id, 0))
        for row in due:
            if row.stage < latest[row.case_id]:
                _finish(row, CaseRecheck.State.SKIPPED, reason="superseded")
                counts["skipped"] += 1
                continue
            reason = skip_reason(row.case)
            if reason:
                _finish(row, CaseRecheck.State.SKIPPED, reason=reason)
                counts["skipped"] += 1
                continue
            if room <= 0:
                counts["capped"] += 1  # stays planned: the next tick tries again
                continue
            row.state, row.started_at = CaseRecheck.State.RUNNING, now
            row.save(update_fields=["state", "started_at"])
            job_ids = []
            for obj, data_type in targets(row.case):
                job_ids += engines.dispatch(obj, data_type, row.case, force=True)
            if not job_ids:
                _finish(row, CaseRecheck.State.SKIPPED, reason="no-jobs")
                counts["skipped"] += 1
                continue
            CaseAnalyzerJob.objects.filter(case=row.case, cortex_job_id__in=job_ids).update(recheck=row)
            room -= CaseAnalyzerJob.objects.filter(recheck=row).count()
            counts["started"] += 1
    return counts


def _would_be(case) -> dict:
    """The verdict the case would get from its newest reports, without keeping any write."""
    from score_process.replay import replay_case

    out = replay_case(case.pk)
    if out.error:
        return {"error": str(out.error)[:200]}
    return {"results": str(out.replay), "score": out.score}


def _apply(case, row: CaseRecheck, before: str) -> dict:
    """Enforce an escalation: score the case again for real, keep the verdict in its history and tell
    the connectors. Never raises: a failure leaves the case as it was and is written to the outcome."""
    from django.core.cache import cache

    from case_handler.models import record_verdict
    from connectors.base import EVENT_CASE_REASSESSED
    from connectors.dispatch import emit
    from score_process.scoring.cortex_analyzers.reports import CortexAnalyzerReports

    lock = f"case_update_lock:{case.pk}"  # the key reconcile_case holds while it scores a case
    if not cache.add(lock, 1, timeout=120):
        return {"applied": False, "apply_error": "busy"}
    try:
        with transaction.atomic():
            CortexAnalyzerReports.get_report(case)
            case.refresh_from_db()
            record_verdict(case, CaseVerdict.Reason.RECHECK,
                           {"recheck": row.pk, "stage": row.stage, "previous": before})
            if is_escalation(before, str(case.results)):
                emit(EVENT_CASE_REASSESSED, case, previous_results=before)
        return {"applied": True, "now": str(case.results)}
    except Exception as exc:  # noqa: BLE001
        logger.exception("recheck %s of case %s: could not apply", row.pk, case.pk)
        return {"applied": False, "apply_error": type(exc).__name__}
    finally:
        cache.delete(lock)


def settle_running() -> dict:
    """Close the running rechecks whose jobs are all done: refresh the open ledger rows through their engines
    (the case is finalised, so no webhook reconciles them), then record the verdict the case would get now."""
    from cortex_job.cortex_utils.cortex_and_job_management import CortexJobManager
    from cortex_job.models import CaseAnalyzerJob

    counts = {"done": 0, "waiting": 0}
    manager = CortexJobManager()
    for row in CaseRecheck.objects.filter(state=CaseRecheck.State.RUNNING).select_related("case")[:BATCH]:
        for job in CaseAnalyzerJob.objects.filter(recheck=row, status__in=CaseAnalyzerJob.PENDING_STATUSES):
            try:
                manager.update_single_job(job)
            except Exception as exc:  # noqa: BLE001 -- one job must not stop the others; the stale sweep closes it
                logger.warning("recheck %s: job refresh failed (%s)", row.pk, type(exc).__name__)
        if CaseAnalyzerJob.objects.filter(recheck=row, status__in=CaseAnalyzerJob.PENDING_STATUSES).exists():
            counts["waiting"] += 1
            continue
        case = row.case
        after = _would_be(case)
        before = {"results": str(case.results), "score": case.final_score}
        changed = bool(after.get("results")) and after["results"] != before["results"]
        applied = {}
        if mode() == "enforce" and changed and is_escalation(before["results"], after["results"]) \
                and case.results == before["results"] and not skip_reason(case):
            applied = _apply(case, row, before["results"])
        _finish(row, CaseRecheck.State.DONE, mode=mode(), before=before, after=after, changed=changed, **applied)
        counts["done"] += 1
        if changed:
            logger.info("recheck %s of case %s: %s -> %s (%s)", row.stage, case.pk, before["results"],
                        after["results"], "applied" if applied.get("applied") else "nothing applied")
    return counts


def run() -> dict:
    """One beat tick: start what is due, settle what is finished."""
    return {"start": start_due(), "settle": settle_running()}


def plan_safely(case) -> None:
    """For the finalisation path: planning must never break it."""
    try:
        plan(case)
    except Exception:  # noqa: BLE001
        logger.exception("could not plan the rechecks of case %s", getattr(case, "pk", "?"))

