"""Give the AI another chance on mails that finalised without it.

When the inference server is down or times out, the mail's AI job fails, the AI vote is missing and the case finalises
as Inconclusive (rule ``analysis-incomplete``). Nobody is told; the redo button used to be the only way out. This sweep
finds those cases, hands the mail to the AI again once the server is healthy, and when the AI has answered scores the
case again, keeps the verdict in its history and tells the reporter if it changed (``case_reassessed``).

Setting ``scoring.ai_recovery_mode``: ``off`` (default), ``log`` (only count what would be retried) or ``on``.
``scoring.ai_recovery_days`` (default 3): how long after finalisation a case is still retried.
"""
from __future__ import annotations

import logging
from datetime import timedelta

from django.db.models import F, Max
from django.utils import timezone

from case_handler.lifecycle import LifecycleState
from case_handler.models import Case, CaseVerdict, Result
from common.mail_limits import NOT_ANALYZED
from settings.config import get_config

logger = logging.getLogger("case_handler.ai_recovery")

MODES = ("off", "log", "on")
DEFAULT_DAYS = 3
MAX_ATTEMPTS = 3  # AI jobs a case may have had in all, the first one included
BACKOFF_MINUTES = 15  # times the number of attempts so far
BATCH = 20
# Verdicts that are missing the AI, not decided: a Dangerous case cannot go up, and a Safe one had its say.
INCOMPLETE = (Result.INCONCLUSIVE, Result.FAILURE)


def mode() -> str:
    value = str(get_config("scoring.ai_recovery_mode", "off") or "off").lower()
    return value if value in MODES else "off"


def window() -> timedelta:
    try:
        return timedelta(days=max(0.0, float(get_config("scoring.ai_recovery_days", DEFAULT_DAYS))))
    except (TypeError, ValueError):
        return timedelta(days=DEFAULT_DAYS)


def _ai_rows(case) -> list:
    from cortex_job.cortex_utils.cortex_and_job_management import ai_analyzer_name
    from cortex_job.models import CaseAnalyzerJob

    return list(CaseAnalyzerJob.objects.filter(case=case, analyzer__name=ai_analyzer_name()).order_by("created_at", "pk"))


def skip_reason(case, now=None) -> str:
    """Why this case is not retried now, or "" when it is."""
    from ai_model.mailinfo import has_assessment
    from connectors.contrib.ai_model.mailtext import mail_archive_for
    from cortex_job.models import CaseAnalyzerJob

    now = now or timezone.now()
    if case.lifecycle_state != LifecycleState.FINALIZED:
        return "not-finalised"
    if case.description == NOT_ANALYZED:
        return "not-analyzed"
    if case.results not in INCOMPLETE or case.results_ai != Result.INCONCLUSIVE:
        return "ai-not-missing"
    if case.reviewed_at is not None or case.challenged_result != Result.UNCHALLENGED:
        return "decided-by-a-person"
    if has_assessment(case):
        return "has-assessment"
    archive = mail_archive_for(case)
    if archive is None or archive.archive is None:
        return "no-archive"
    rows = _ai_rows(case)
    if len(rows) >= MAX_ATTEMPTS:
        return "attempts"
    if rows:
        last = rows[-1]
        if last.status in CaseAnalyzerJob.PENDING_STATUSES:
            return "in-flight"
        if last.status == CaseAnalyzerJob.STATUS_SUCCESS:
            return "ai-answered"  # it ran and had nothing to say (a placeholder or an invitation): no vote is right
        waited = now - (last.completed_at or last.created_at)
        if waited < timedelta(minutes=BACKOFF_MINUTES * len(rows)):
            return "backoff"
    return ""


def ai_ready() -> tuple[bool, str]:
    """The AI engine is enabled and its server answers: retrying into an outage only burns an attempt."""
    from connectors import engines
    from connectors.registry import registry

    if "ai_model" not in engines.enabled_engines():
        return False, "the ai_model connector is not enabled"
    status = registry.instantiate("ai_model").health_check()
    return bool(status.ok), str(status.detail or "")[:200]


def candidates(now=None):
    now = now or timezone.now()
    return (
        Case.objects.filter(
            lifecycle_state=LifecycleState.FINALIZED, finalized_at__gte=now - window(),
            results__in=INCOMPLETE, results_ai=Result.INCONCLUSIVE, reviewed_at__isnull=True,
            fileOrMail__mail__isnull=False,
        )
        .select_related("fileOrMail__mail").order_by("finalized_at")
    )


def start(now=None) -> dict:
    """Hand the mails of the eligible cases to the AI again (``on``), or only count them (``log``)."""
    from ai_model.mailinfo import dispatch_mail_ai

    current = mode()
    if current == "off":
        return {"mode": "off"}
    now = now or timezone.now()
    eligible = [c for c in candidates(now)[: BATCH * 5] if not skip_reason(c, now)][:BATCH]
    counts = {"mode": current, "eligible": len(eligible), "started": 0}
    if not eligible or current == "log":
        if eligible:
            logger.info("ai recovery (log): would retry the AI on cases %s", [c.pk for c in eligible])
        return counts
    ready, detail = ai_ready()
    if not ready:
        logger.info("ai recovery: the AI is not ready (%s); %d case(s) wait", detail, len(eligible))
        counts["not_ready"] = True
        return counts
    for case in eligible:
        try:
            if dispatch_mail_ai(case):
                counts["started"] += 1
        except Exception:  # noqa: BLE001 -- one case must not stop the others
            logger.exception("ai recovery: could not hand case %s to the AI", case.pk)
    return counts


def _announce(before: str, after: str) -> bool:
    return before != after


def settle() -> dict:
    """Score again the cases whose AI answered after their latest verdict: the answer is already on the case (the
    connector wrote it), so the verdict is recomputed, kept in the history and, when it changed, announced."""
    from case_handler.reassess import rescore
    from cortex_job.cortex_utils.cortex_and_job_management import ai_analyzer_name
    from cortex_job.models import CaseAnalyzerJob

    counts = {"applied": 0, "changed": 0, "busy": 0, "failed": 0}
    since = timezone.now() - window() - timedelta(days=1)
    rows = (
        CaseAnalyzerJob.objects
        .filter(analyzer__name=ai_analyzer_name(), status=CaseAnalyzerJob.STATUS_SUCCESS, created_at__gte=since,
                case__lifecycle_state=LifecycleState.FINALIZED, case__finalized_at__isnull=False,
                created_at__gt=F("case__finalized_at"))
        .select_related("case").order_by("pk")[: BATCH * 3]
    )
    for row in rows:
        case = row.case
        # Answered after the case's latest verdict, whatever its reason (a redo finalises again and writes one;
        # finalized_at keeps the first time): then no verdict has seen this answer yet.
        latest = CaseVerdict.objects.filter(case=case).aggregate(at=Max("at"))["at"] or case.finalized_at
        if latest is not None and row.created_at <= latest:
            continue
        result = rescore(case, CaseVerdict.Reason.RECOVERY, {"ai_job": row.cortex_job_id}, announce=_announce)
        if result.get("applied"):
            counts["applied"] += 1
            counts["changed"] += bool(result.get("changed"))
        elif result.get("apply_error") == "busy":
            counts["busy"] += 1  # the next tick tries again
        else:
            counts["failed"] += 1
    return counts


def run() -> dict:
    """One beat tick: retry what is eligible, then settle what the AI answered. Settling runs whatever the mode, so
    an answer that arrives after the mode was turned off is still applied."""
    return {"start": start(), "settle": settle()}
