"""Which report of an analyzer stands for it: the newest, unless that one did not finish well.

A re-analysis files a new report beside the old one. If the new one failed (a timeout, a rate limit, an upstream
outage) or is still running, it must not replace an older report that succeeded: the analyzer would then vote
nothing, or count as failed, on evidence that was good a moment ago. Without an older success the newest report
stands, whatever its status, so a failure is still seen as a failure.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Any

SUCCESS = "Success"


def newest_per_key(reports: Iterable[Any], key: Callable[[Any], Any]) -> list:
    """``reports`` newest first -> one report per ``key``: the newest, or the newest successful one when the newest
    did not succeed. The result keeps the order in which each key first appeared."""
    chosen: dict = {}
    for report in reports:
        k = key(report)
        current = chosen.get(k)
        if current is None:
            chosen[k] = report
        elif current.status != SUCCESS and report.status == SUCCESS:
            chosen[k] = report
    return list(chosen.values())
