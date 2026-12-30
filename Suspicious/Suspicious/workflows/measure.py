"""Measure a workflow on mails a person has labelled. Writes nothing to the database.

A mail may be hostile and its text may show in an exception, so a failure is only ever a fixed reason or a class name.
A case and a mail file give different items (see ``material``), so each set is counted on its own.
"""
from __future__ import annotations

import os
import stat
from collections import Counter
from dataclasses import dataclass

from case_handler.models import CaseVerdict
from score_process.replay import wilson

from .checks import FAILED
from .material import MAX_EML_BYTES, from_bytes, from_case
from .runner import execute

# today's own verdicts: case.results may hold the analyst's
_TODAY = (CaseVerdict.Reason.INITIAL, CaseVerdict.Reason.RECHECK, CaseVerdict.Reason.RECOVERY)


@dataclass
class Row:
    set_name: str
    label: str
    level: str | None
    rule: str | None
    checks_fired: tuple[str, ...]  # the keys of the facts that fired, each once
    today: str | None = None  # None for a mail file; "" for a case with no verdict of today
    error: str | None = None
    check_failed: bool = False  # at least one step failed
    headers_cut: bool = False  # a header or a body part was cut to its cap


def _run(set_name, label, definition, material, layers, today=None) -> Row:
    record = execute(definition, material, layers=layers)
    fired = sorted({f.key for step in record.steps for result in step.results for f in result.facts})
    failed = any(result.status == FAILED for step in record.steps for result in step.results)
    return Row(set_name, label, record.verdict.level, record.verdict.rule, tuple(fired), today, check_failed=failed,
               headers_cut=material.headers_cut)


def _failed(set_name, label, reason) -> Row:
    return Row(set_name, label, None, None, (), error=reason)


def case_row(case, label, definition, layers) -> Row:
    try:
        material = from_case(case)
        if material.msg is None:
            return _failed("cases", label, material.error)
        verdict = CaseVerdict.objects.filter(case=case, reason__in=_TODAY).order_by("at", "pk").last()
        return _run("cases", label, definition, material, layers, verdict.results if verdict else "")
    except Exception as exc:  # noqa: BLE001 -- one case costs one row
        return _failed("cases", label, type(exc).__name__)


def _read(path) -> bytes:
    """A regular file's bytes, one past the size limit at most. A symlink is not followed, a pipe does not block."""
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            raise ValueError("not a regular file")
        return fh.read(MAX_EML_BYTES + 1)


def _file_row(set_name, label, path, definition, layers) -> Row:
    try:
        raw = _read(path)
        if len(raw) > MAX_EML_BYTES:
            return _failed(set_name, label, "too large")
        material = from_bytes(raw)  # never headers_trusted: a file proves no sender
        # the parser takes any bytes as a body: a file with no header at all is not a mail
        if material.msg is None or not material.msg.keys():
            return _failed(set_name, label, "not a mail")
        return _run(set_name, label, definition, material, layers)
    except Exception as exc:  # noqa: BLE001 -- one file costs one row
        return _failed(set_name, label, type(exc).__name__)


def directory_rows(set_name, label, directory, definition, layers):
    """A row for every file under ``directory``. Symlinked directories are not entered."""
    unlisted: list[OSError] = []
    for folder, subfolders, names in os.walk(directory, onerror=unlisted.append):
        subfolders.sort()
        for name in sorted(names):
            yield _file_row(set_name, label, os.path.join(folder, name), definition, layers)
    for error in unlisted:
        yield _failed(set_name, label, type(error).__name__)


def _rate(k, n) -> dict:
    lo, hi = wilson(k, n)
    return {"k": k, "n": n, "rate": k / n if n else None, "lo": lo, "hi": hi}


def _verdicts(pairs: list[tuple[str, str]]) -> dict:
    """``pairs`` are (label, level)."""
    matrix: dict[str, Counter] = {}
    for label, level in pairs:
        matrix.setdefault(label, Counter())[level] += 1

    def called(label, level):
        of = matrix.get(label, Counter())
        return _rate(of[level], of.total())

    return {
        "n": len(pairs),
        "matrix": {label: dict(levels) for label, levels in matrix.items()},
        "dangerous_called_safe": called("Dangerous", "Safe"),
        "safe_called_dangerous": called("Safe", "Dangerous"),
        "inconclusive": _rate(sum(level == "Inconclusive" for _, level in pairs), len(pairs)),
    }


def summarise(rows: list[Row], set_names=()) -> dict:
    """``set_names``: sets that are reported even when they have no row."""
    sets: dict[str, list[Row]] = {name: [] for name in set_names}
    for row in rows:
        sets.setdefault(row.set_name, []).append(row)
    out = {}
    for name, of_set in sets.items():
        read = [r for r in of_set if not r.error]
        facts: dict[str, Counter] = {}
        for row in read:
            for key in row.checks_fired:
                facts.setdefault(key, Counter())[row.label] += 1
        out[name] = summary = {
            "read": len(read),
            "failed": len(of_set) - len(read),
            "errors": dict(Counter(r.error for r in of_set if r.error)),
            "with_failed_checks": sum(r.check_failed for r in read),
            "with_cut_headers": sum(r.headers_cut for r in read),
            "workflow": _verdicts([(r.label, r.level) for r in read]),
            "rules": dict(Counter(r.rule for r in read)),
            "facts": {key: dict(labels) for key, labels in sorted(facts.items())},
        }
        if any(r.today is not None for r in read):
            compared = [r for r in read if r.today]
            # today's rates cover these mails only: the workflow is counted on them too, to be read side by side
            summary["workflow_same_cases"] = _verdicts([(r.label, r.level) for r in compared])
            summary["today"] = _verdicts([(r.label, r.today) for r in compared])
            summary["today"]["without"] = sum(r.today == "" for r in read)
    return out
