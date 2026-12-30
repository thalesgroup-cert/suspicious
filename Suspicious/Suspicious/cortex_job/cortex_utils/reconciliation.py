import logging
from datetime import timedelta

from django.utils import timezone

from common.mail_limits import NOT_ANALYZED
from connectors.dispatch import emit as emit_connector_event
from cortex_job.cortex_utils.aggregate import CaseAggregate, aggregate_case, unread_files
from cortex_job.cortex_utils.cortex_and_job_management import CortexJobManager
from score_process.scoring.cortex_analyzers.reports import CortexAnalyzerReports

logger = logging.getLogger("tasp.cron.update_ongoing_case_jobs")


def _describe(agg: CaseAggregate, analysis_done: int = 0) -> str:
    if agg.scored == 0:
        if analysis_done > 0:
            return ("Analysis complete using results reused from a prior "
                    "identical submission.")
        return ("No analyzer was applicable to this submission, so it could "
                "not be analysed. Check that an analysis connector is "
                "enabled and offers analyzers for this type of data.")
    if agg.failure == 0:
        return "All analyzers completed successfully. You can now view the full results."
    if agg.success == 0:
        return "All analyzers failed to run. Please check the configuration and retry."
    return (f"{agg.success}/{agg.scored} analyzers succeeded. "
            "Consider rerunning the rest for a complete analysis.")


def finalise(case) -> None:
    """Compute verdict + side-effects (scoring black box) and set description.

    Does NOT change status/lifecycle_state: the caller owns transitions.
    """
    from api.utils.analyzer_reports import reports_for_case
    from score_process.scoring.collect import reapply_allow_list
    reapply_allow_list(reports_for_case(case, defer_full=True))
    agg = aggregate_case(case)
    if case.description == NOT_ANALYZED:
        # nothing was analyzed: a report shared with another case must not give this one a verdict
        case.results, case.final_score = Result.FAILURE, 0
    else:
        CortexAnalyzerReports.get_report(case)
        case.description = _describe(agg, case.analysis_done)
        if unread := unread_files(case):
            case.description += (f" {unread} {'file' if unread == 1 else 'files'} could not be sent to the file "
                                 "analyzers: the content was not analyzed.")
    case.save()


from case_handler.lifecycle import LifecycleState, transition
from case_handler.models import Result, record_verdict
from case_handler.recheck import plan_safely as plan_rechecks
from cortex_job.cortex_utils.derived_observables import ingest_derived_observables
from cortex_job.models import CaseAnalyzerJob
from workflows.compare import start_safely as compare_safely

_TERMINAL = {LifecycleState.FINALIZED, LifecycleState.CONTESTED}

# How long a case may sit without a recorded launch before it finalises on whatever jobs exist.
# A web mail's jobs are launched by a Celery task, so a busy or restarting worker needs room.
RECONCILE_DISPATCH_GRACE = timedelta(minutes=15)


def reconcile_case_core(case) -> None:
    """Advance one case. Caller MUST hold the per-case lock."""
    if case.lifecycle_state in _TERMINAL:
        return

    mgr = CortexJobManager()
    pending = list(
        CaseAnalyzerJob.objects
        .filter(case=case, status__in=CaseAnalyzerJob.PENDING_STATUSES)
        .select_related("analyzer_report")
    )
    for caj in pending:
        mgr.update_single_job(caj)

    still_pending = CaseAnalyzerJob.objects.filter(
        case=case, status__in=CaseAnalyzerJob.PENDING_STATUSES
    ).exists()

    if still_pending:
        if case.lifecycle_state == LifecycleState.CREATED:
            transition(case, LifecycleState.ANALYZING)
        return

    # A deferred engine job (run_engine_job) closes its row and writes its fields outside the case
    # lock, possibly after the caller loaded `case`: reload so scoring reads them and save() does
    # not undo them.
    case.refresh_from_db()

    if case.dispatched_at is None and case.creation_date > timezone.now() - RECONCILE_DISPATCH_GRACE:
        return

    if ingest_derived_observables(case) > 0:
        # Extractors surfaced new indicators: they are pending CaseAnalyzerJobs
        # now; the next reconcile pass (webhook or 300s poll) carries on.
        return

    if case.lifecycle_state != LifecycleState.SCORING:
        transition(case, LifecycleState.SCORING)
    finalise(case)
    record_verdict(case)
    transition(case, LifecycleState.FINALIZED)
    plan_rechecks(case)
    emit_connector_event("case_finalised", case)
    compare_safely(case)
