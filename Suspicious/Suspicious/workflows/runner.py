"""One walk through a workflow for one message: which checks ran, what each answered and the verdict. Writes nothing."""
from __future__ import annotations

import time
from dataclasses import dataclass, replace

from celery.exceptions import SoftTimeLimitExceeded

from score_process.scoring.sources import SourceVerdict

from .checks import CHECKS, DONE, FAILED, NO_DATA, NOTHING, SKIPPED, CheckResult, declared_outputs, way_out
from .facts import DEFAULT_CAP, GROUP_CAPS, Fact
from .graph import decide, ready, unreached, validate
from .material import Item, Material, value
from .scoring import INCONCLUSIVE_SCORE, RunInput, RunVerdict, score_run

# the column sizes of WorkflowStep and WorkflowRun
MAX_BLOCK, MAX_LABEL, MAX_WAY, MAX_DETAIL, MAX_REASON = 100, 200, 50, 300, 500
# The checks a run needs, done or with nothing to check, before it can say Safe, whatever the workflow marks required:
# every base check that can find something wrong with a mail. Earlier cases of the sender give no fact.
# base.unpack is left out: it is added by hand, and then `required` is what keeps a run with a shut archive from Safe.
SAFE_NEEDS = ("base.lists", "base.origin", "base.headers", "base.conversation", "base.links", "base.link_text",
              "base.content", "base.wording", "base.domains", "base.attachments")
BAD_SHAPE = "the check answered in a shape the runner cannot read"
INVALID = "invalid-workflow"


@dataclass
class StepRecord:
    block: str
    label: str
    layer: str
    way: str
    results: list[CheckResult]
    duration_ms: int


@dataclass
class RunRecord:
    steps: list[StepRecord]
    verdict: RunVerdict
    left_out: dict[str, int]


def _text(text, limit: int) -> str:
    """Text that fits its column: what is not printable, lone surrogates included, is dropped."""
    return "".join(c for c in str(text) if c.isprintable())[:limit]


def _record(ident: str, block: dict, way: str = "", results=(), layer: str = "", label: str = "", ms: int = 0) -> StepRecord:
    results = [replace(r, detail=_text(r.detail, MAX_DETAIL)) for r in results]
    return StepRecord(_text(ident, MAX_BLOCK), _text(block.get("label") or label or ident, MAX_LABEL), layer,
                      _text(way, MAX_WAY), results, ms)


def _fact(f) -> Fact | None:
    """The fact with its points between 0 and its group's cap, None when it is not a fact of whole points."""
    if not (isinstance(f, Fact) and type(f.points) is int and all(isinstance(t, str) for t in (f.key, f.group, f.note))):
        return None
    return replace(f, points=min(max(f.points, 0), GROUP_CAPS.get(f.group, DEFAULT_CAP)))


def _result(r) -> CheckResult | None:
    if not (isinstance(r, CheckResult) and r.status in (DONE, NOTHING, NO_DATA, FAILED, SKIPPED)
            and isinstance(r.detail, str) and isinstance(r.outputs, dict) and isinstance(r.facts, list)
            and isinstance(r.sources, list) and all(isinstance(s, SourceVerdict) for s in r.sources)
            and (r.item is None or isinstance(r.item, Item) and isinstance(r.item.type, str)
                 and isinstance(r.item.label, str))):
        return None
    facts = [_fact(f) for f in r.facts]
    return None if None in facts else replace(r, facts=facts)


def _checked(results) -> list[CheckResult]:
    """What a check answered, read before anything else uses it: a shape it should not have fails the check."""
    out = [_result(r) for r in results] if isinstance(results, (list, tuple)) else [None]
    return [CheckResult(FAILED, detail=BAD_SHAPE)] if None in out else out


def _check_step(ident: str, block: dict, material: Material, layers, late: bool) -> StepRecord:
    check = CHECKS.get(block.get("check"))
    start = time.monotonic()
    if late:
        results = [CheckResult(FAILED, detail="ran out of time")]
    elif check is None:
        results = [CheckResult(FAILED, detail="unknown check")]
    elif check.layer not in layers:
        results = [CheckResult(SKIPPED, detail=f"the {check.layer} layer is off")]
    else:
        try:
            results = _checked(check.run(material, block) if check.takes_block else check.run(material))
        except SoftTimeLimitExceeded:
            raise
        except Exception as exc:  # noqa: BLE001 -- the class name only, as checks._guarded
            results = [CheckResult(FAILED, detail=type(exc).__name__)]
    return _record(ident, block, way_out(results), results, check.layer if check else "", check.label if check else "",
                   int((time.monotonic() - start) * 1000))


def _add(into: list, new: list) -> None:
    into += [x for x in new if x not in into]  # the same block twice, or two attachments of one name, count once


def _verdict(material: Material, checks: list[tuple[dict, StepRecord]]) -> RunVerdict:
    message, facts, sources, keys, used = [], {}, {}, {}, set()
    for _, step in checks:
        for result in step.results:
            item = result.item
            if item is None:
                _add(message, result.facts)
                continue
            full = (item.type, value(item))
            if full not in keys:
                # numbered when another item was cut to the same label: two items are never scored as one
                key, n = (item.type, item.label), 1
                while key in used:
                    n += 1
                    key = (item.type, f"{item.label} #{n}")
                keys[full] = key
                used.add(key)
            _add(facts.setdefault(keys[full], []), result.facts)
            if result.sources:
                _add(sources.setdefault(keys[full], []), result.sources)
    unsatisfied = [step.label for block, step in checks if (block.get("required") or block.get("check") in SAFE_NEEDS)
                   and (not step.results or any(r.status in (FAILED, SKIPPED, NO_DATA) for r in step.results))]
    ran = {block.get("check") for block, _ in checks}
    unsatisfied += [CHECKS[key].label for key in SAFE_NEEDS if key not in ran]
    unsatisfied = list(dict.fromkeys(unsatisfied))  # a check in two blocks is named once
    verdict = score_run(RunInput(
        deny_reason=material.deny_reason,
        # a mail or a list that cannot be read is never Safe, whatever the graph checks
        sender_proven=(material.sender_proven and material.msg is not None and not material.lists_error
                       and not material.headers_cut),
        message_facts=message, item_facts=facts, item_sources=sources, unsatisfied=unsatisfied,
        planned=len(checks),
        answered=sum(any(r.status in (DONE, NOTHING) for r in step.results) for _, step in checks),
    ))
    return replace(verdict, reason=_text(verdict.reason, MAX_REASON))


def execute(definition: dict, material: Material, *, layers=("base", "connector"), budget_s: float = 240) -> RunRecord:
    """The budget is looked at between checks: none is interrupted. A stored definition is validated again here (a row
    can be changed in the database): one with a problem runs nothing and is Inconclusive."""
    problems = validate(definition, declared_outputs())
    if problems:
        reason = _text(f"The stored workflow is not valid: {problems[0].message}", MAX_REASON)
        return RunRecord([], RunVerdict("Inconclusive", INCONCLUSIVE_SCORE, 0, 0, INVALID, reason), {})
    blocks = definition["blocks"]
    deadline = time.monotonic() + budget_s
    taken, outputs, steps, checks = {}, {}, [], []

    def run_check(ident, late=False):
        step = _check_step(ident, blocks[ident], material, layers, late)
        steps.append(step)
        checks.append((blocks[ident], step))
        taken[ident] = step.way
        outputs[ident] = [r.outputs for r in step.results]

    while waiting := ready(definition, taken):
        ident = waiting[0]
        block = blocks[ident]
        if block["type"] == "check":
            if time.monotonic() >= deadline:
                skipped = unreached(definition, taken)
                for other, body in blocks.items():
                    if body["type"] == "check" and other not in taken and other not in skipped:
                        run_check(other, late=True)
                steps.extend(_record(i, b, label="End") for i, b in blocks.items() if b["type"] == "end")
                break
            run_check(ident)
        elif block["type"] == "decision":
            taken[ident] = decide(block, outputs)
            steps.append(_record(ident, block, taken[ident]))
        elif block["type"] == "end":
            taken[ident] = ""
            steps.append(_record(ident, block, label="End"))
        else:
            taken[ident] = "next"
    return RunRecord(steps, _verdict(material, checks), dict(material.left_out))
