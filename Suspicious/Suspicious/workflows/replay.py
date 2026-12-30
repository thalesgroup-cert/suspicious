"""Replay a draft over past mail cases: today's verdict beside the draft's. Progress lives in the cache for an hour; nothing is written to the database."""
from __future__ import annotations

import logging
import uuid
from datetime import timedelta

from django.core.cache import cache
from django.utils import timezone

from .material import from_case
from .runner import execute

log = logging.getLogger(__name__)

REPORTS_KEPT = timedelta(days=30)  # the default of tasp.cron.cleanup.delete_old_analyzer_reports
LEVELS = ("Safe", "Inconclusive", "Suspicious", "Dangerous")
KEPT_S = 3600  # how long a replay can be read back
CASE_BUDGET_S = 20
DEFAULT_LIMIT, MAX_LIMIT = 50, 200


def key(job_id: str) -> str:
    return f"workflow_replay:{job_id}"


def pending_key(user_id: int) -> str:
    return f"workflow_replay:pending:{user_id}"


def start(user_id: int, workflow_id: int, case_ids: list[int]) -> str:
    """Make the job record the status endpoint reads; the caller queues the task."""
    job_id = uuid.uuid4().hex
    cache.set(key(job_id), {"user": user_id, "workflow": workflow_id, "state": "running", "total": len(case_ids),
                            "done": 0, "rows": []}, KEPT_S)
    return job_id


def run(job_id: str, definition: dict, case_ids: list[int], user_id: int) -> None:
    """Run the definition on each case in turn, updating the record after every case."""
    from case_handler.models import Case
    job = cache.get(key(job_id))
    if job is None:
        return
    try:
        for case_id in case_ids:
            job["rows"].append(_row(Case, case_id, definition))
            job["done"] += 1
            cache.set(key(job_id), job, KEPT_S)
        job["state"] = "done"
    except BaseException:  # a killed or failing worker must not leave the bar running for ever
        job["state"] = "failed"
        raise
    finally:
        cache.set(key(job_id), job, KEPT_S)
        cache.delete(pending_key(user_id))


def _row(Case, case_id: int, definition: dict) -> dict:
    case = Case.objects.select_related("fileOrMail", "nonFileIocs").filter(pk=case_id).first()
    if case is None:
        return {"case_id": case_id, "error": "The investigation is gone."}
    try:
        verdict = execute(definition, from_case(case), budget_s=CASE_BUDGET_S).verdict
    except Exception:
        log.exception("workflow replay: case %s", case_id)
        return {"case_id": case_id, "today": case.results, "error": "This case could not be run."}
    # a case older than the reports are kept ran its checks without them, so a change may not be the draft's doing
    # today's verdict can be something the workflow never answers (Failure, Unchallenged, AllowListed)
    comparable = case.results in LEVELS
    return {"case_id": case_id, "today": case.results, "level": verdict.level, "points": verdict.points,
            "comparable": comparable, "changed": comparable and verdict.level != case.results,
            "created": case.creation_date.isoformat(),
            "reports_expired": case.creation_date < timezone.now() - REPORTS_KEPT}
