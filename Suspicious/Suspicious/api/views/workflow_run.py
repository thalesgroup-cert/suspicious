"""The newest compare run of a case, one entry per check. Reads the workflows_* tables only."""
from __future__ import annotations

from itertools import groupby

from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import OpenApiResponse, extend_schema
from rest_framework.exceptions import NotFound
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from api.permissions.submissions import has_elevated_view
from api.views.investigations import IsInvestigator
from case_handler.models import Case
from profiles.profiles_utils.scope import scoped_case_queryset
from workflows.checks import CHECKS, DONE, FAILED, NO_DATA, NOTHING, SKIPPED
from workflows.facts import Fact, total
from workflows.models import WorkflowRun

# a check with several items reads as its worst: one item not checked outweighs any number found clear
_STATUS_ORDER = (FAILED, SKIPPED, NO_DATA, DONE, NOTHING)
_FLAG_RANK = {"malicious": 2, "suspicious": 1}


def _item(row):
    facts = sorted(row.facts, key=lambda f: -f["points"])
    sources = sorted(({"name": s["name"], "verdict": "failed" if s["failed"] else s["verdict"]} for s in row.sources),
                     key=lambda s: -_FLAG_RANK.get(s["verdict"], 0))
    return {"item": row.item, "status": row.status, "detail": row.detail, "sources": sources,
            "facts": [{"points": f["points"], "note": f["note"]} for f in facts]}


def _points(rows) -> int:
    return total([Fact(**f) for row in rows for f in row.facts])


def _step(rows):
    statuses = {r.status for r in rows}
    worst_first = sorted(rows, key=lambda r: (-max((_FLAG_RANK.get(s["verdict"], 0) for s in r.sources), default=0),
                                              -_points([r])))
    # as the run scores it: what is about the message adds up, of the items only the worst counts
    points = _points([r for r in rows if not r.item]) + max((_points([r]) for r in rows if r.item), default=0)
    return {"block": rows[0].block, "label": rows[0].label, "layer": rows[0].layer, "way": rows[0].way, "points": points,
            "status": next((s for s in _STATUS_ORDER if s in statuses), rows[0].status),
            "items": [_item(r) for r in worst_first]}


def _stop(rows):
    """One block the run went through: the way it took, and for a check what it found and how long it took."""
    status = rows[0].status and _step(rows)["status"]
    return {"block": rows[0].block, "way": rows[0].way, "status": status or "",
            "points": _step(rows)["points"] if status else 0, "duration_ms": rows[0].duration_ms}


def _not_reached(definition, reached) -> list[str]:
    """The labels of the checks of the version that left no row, named as the runner names them."""
    return [block.get("label") or getattr(CHECKS.get(block.get("check")), "label", ident)
            for ident, block in definition.get("blocks", {}).items()
            if block.get("type") == "check" and ident not in reached]


def report(definition: dict, step_rows) -> dict:
    """The checks of a run from its step rows in order, saved or not."""
    checks = [list(rows) for _, rows in groupby(step_rows, key=lambda r: r.position)]
    return {
        "duration_ms": sum(rows[0].duration_ms for rows in checks),  # every row of a check repeats its time
        "steps": [_step(rows) for rows in checks if rows[0].status],  # decisions and ends have no status
        "path": [_stop(rows) for rows in checks],  # every block in the order the run went through it
        "not_reached": _not_reached(definition, {rows[0].block for rows in checks}),
    }


def _payload(run: WorkflowRun) -> dict:
    return {
        "workflow": run.version.workflow.name, "version": run.version.number, "finished_at": run.finished_at,
        "today": run.current_result, "level": run.level, "score": run.score, "confidence": run.confidence,
        "points": run.points, "rule": run.rule, "reason": run.reason, "left_out": run.left_out,
        **report(run.version.definition, run.steps.order_by("position", "pk")),
    }


@extend_schema(responses={200: OpenApiTypes.OBJECT, 404: OpenApiResponse(description="Investigation not found.")})
class WorkflowRunView(APIView):
    permission_classes = [IsAuthenticated, IsInvestigator]

    def get(self, request, case_id: int):
        # the scope of the investigation page without its prefetches: this is asked on every case page
        case = scoped_case_queryset(Case.objects.only("reporter_id"), request.user).filter(pk=case_id).first()
        # A CISO on their own submission is its reporter, not its analyst.
        if case is None or not has_elevated_view(request.user, case):
            raise NotFound("Investigation not found.")
        run = (WorkflowRun.objects.filter(case=case, state=WorkflowRun.State.DONE)
               .select_related("version__workflow").order_by("-pk").first())
        return Response({"run": _payload(run) if run else None})
