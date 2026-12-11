"""Score a finalised case again for real and tell the world, in one place.

Used by the living verdict (a re-analysis that raised the verdict) and by the AI recovery (the AI answered after
the case had finalised without it). The case lock is the one ``reconcile_case`` holds while it scores, so the two
never run together; the verdict is kept in the case's history; ``case_reassessed`` is emitted when the caller says the
change is worth announcing.
"""
from __future__ import annotations

import logging
from collections.abc import Callable

from django.core.cache import cache
from django.db import transaction

logger = logging.getLogger("case_handler.reassess")

LOCK_TTL = 120


def rescore(case, reason: str, sources: dict, announce: Callable[[str, str], bool]) -> dict:
    """Score ``case`` from its current reports, record the verdict as ``reason`` with ``sources`` (the previous verdict
    is added), and emit ``case_reassessed`` when ``announce(before, after)`` is true. Never raises: a failure rolls
    back and comes back as ``apply_error``; a case being scored elsewhere comes back as ``busy``."""
    from case_handler.models import record_verdict
    from connectors.base import EVENT_CASE_REASSESSED
    from connectors.dispatch import emit
    from score_process.scoring.cortex_analyzers.reports import CortexAnalyzerReports

    lock = f"case_update_lock:{case.pk}"
    if not cache.add(lock, 1, timeout=LOCK_TTL):
        return {"applied": False, "apply_error": "busy"}
    try:
        before = str(case.results)
        with transaction.atomic():
            CortexAnalyzerReports.get_report(case)
            case.refresh_from_db()
            record_verdict(case, reason, {**sources, "previous": before})
            after = str(case.results)
            if announce(before, after):
                emit(EVENT_CASE_REASSESSED, case, previous_results=before)
        return {"applied": True, "now": after, "changed": before != after}
    except Exception as exc:  # noqa: BLE001
        logger.exception("could not score case %s again (%s)", case.pk, reason)
        return {"applied": False, "apply_error": type(exc).__name__}
    finally:
        cache.delete(lock)
