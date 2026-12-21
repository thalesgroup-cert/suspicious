"""The workflow editor: list, copy, save drafts, publish, choose the running one. The rules are in workflows.editing."""
from __future__ import annotations

from dataclasses import replace

from django.core.cache import cache
from django.shortcuts import get_object_or_404
from django.utils import timezone
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import extend_schema
from rest_framework import serializers
from rest_framework.exceptions import NotFound, ParseError
from rest_framework.parsers import JSONParser
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from api.audit import log_workflow_change
from api.permissions.submissions import has_elevated_view
from api.permissions.workflows import CanManageWorkflows
from api.views.downloads import get_request_ip
from api.views.workflow_run import report
from case_handler.models import Case
from profiles.profiles_utils.scope import scoped_case_queryset
from score_process.replay import road_of
from workflows import editing, graph
from workflows.checks import CHECKS
from workflows.compare import _rows, mode
from workflows.material import from_bytes, from_case
from workflows.models import Workflow, WorkflowChoice, WorkflowRun
from workflows.runner import execute
from workflows import patterns, replay
from workflows.starter import current_version
from workflows.tasks import replay_draft


class CreateSerializer(serializers.Serializer):
    name = serializers.CharField(max_length=100)
    copy_of = serializers.IntegerField(required=False)
    definition = serializers.JSONField(required=False)  # an imported file, in place of copy_of

    def validate(self, data):
        if ("copy_of" in data) == ("definition" in data):
            raise serializers.ValidationError("Give copy_of or definition, one of the two.")
        return data


class DraftSerializer(serializers.Serializer):
    definition = serializers.JSONField()
    revision = serializers.IntegerField(min_value=0)


class PublishSerializer(serializers.Serializer):
    revision = serializers.IntegerField(min_value=0)
    note = serializers.CharField(max_length=200, required=False, allow_blank=True, default="")


class TrySerializer(serializers.Serializer):
    case_id = serializers.IntegerField(min_value=1)
    published = serializers.BooleanField(default=False)  # the published version, not the draft


MAX_PASTED = 2_000_000  # characters of a mail pasted to try a workflow on


class UpdateSerializer(serializers.Serializer):
    name = serializers.CharField(max_length=100, required=False)
    description = serializers.CharField(max_length=500, required=False, allow_blank=True)
    archived = serializers.BooleanField(required=False)

    def validate(self, attrs):
        if not attrs:
            raise serializers.ValidationError("Nothing to change.")
        return attrs


class ReplaySerializer(serializers.Serializer):
    limit = serializers.IntegerField(min_value=1, max_value=replay.MAX_LIMIT, default=replay.DEFAULT_LIMIT)


class TryPastedSerializer(serializers.Serializer):
    mail = serializers.CharField(max_length=MAX_PASTED, trim_whitespace=False)
    published = serializers.BooleanField(default=False)


TRY_BUDGET_S = 30  # a try holds a web worker
REPORTS_KEPT = replay.REPORTS_KEPT


def _name(user) -> str | None:
    return user.username if user else None


def _running_id() -> int | None:
    """The workflow compare mode runs for mail."""
    choice = WorkflowChoice.objects.select_related("workflow").filter(subject="mail").first()
    if choice and choice.workflow.current_id:
        return choice.workflow_id
    return Workflow.objects.filter(name="Starter mail").values_list("pk", flat=True).first()


def _summary(workflow: Workflow, running: int | None) -> dict:
    current = workflow.current
    return {"id": workflow.pk, "name": workflow.name, "subject": workflow.subject,
            "shipped": editing.shipped(workflow), "description": workflow.description, "archived": workflow.archived, "running": workflow.pk == running,
            "number": current.number if current else None,
            "published_by": _name(current.published_by) if current else None,
            "published_at": current.published_at if current else None,
            "edited_by": _name(workflow.draft_by), "edited_at": workflow.draft_at}


def _definition(workflow: Workflow, published: bool) -> dict | None:
    """What a try runs: the saved draft, or else the current definition; the current one only when asked for."""
    if published:
        if not workflow.current:
            raise editing.Refused("unpublished", "Nothing is published yet.")
        return workflow.current.definition
    if workflow.draft is None and workflow.current:
        return workflow.current.definition
    return workflow.draft


def _detail(pk: int) -> dict:
    workflow = get_object_or_404(Workflow.objects.select_related("current__published_by", "draft_by"), pk=pk)
    draft = workflow.draft
    if draft is None and workflow.current:
        draft = workflow.current.definition
    versions = workflow.versions.select_related("published_by").defer("definition").order_by("-number")
    return {**_summary(workflow, _running_id()), "revision": workflow.draft_revision, "draft": draft,
            "draft_by": _name(workflow.draft_by), "draft_at": workflow.draft_at,
            "problems": editing.problems(draft) if draft is not None else [],
            "versions": [{"number": v.number, "note": v.note, "published_by": _name(v.published_by),
                          "published_at": v.published_at} for v in versions]}


class _Parser(JSONParser):
    """A body nested too deep is the client's mistake: json raises RecursionError, which DRF does not catch."""

    def parse(self, stream, media_type=None, parser_context=None):
        try:
            return super().parse(stream, media_type, parser_context)
        except RecursionError:
            raise ParseError("The body is nested too deep.") from None


class _WorkflowView(APIView):
    permission_classes = [IsAuthenticated, CanManageWorkflows]
    parser_classes = [_Parser]

    def handle_exception(self, exc):
        if isinstance(exc, editing.Refused):
            return Response({"detail": exc.detail, **exc.extra}, status=409 if exc.code == "conflict" else 400)
        return super().handle_exception(exc)

    def body(self, serializer_class):
        serializer = serializer_class(data=self.request.data)
        serializer.is_valid(raise_exception=True)
        return serializer.validated_data

    def workflow(self, pk: int) -> Workflow:
        return get_object_or_404(Workflow.objects.select_related("current"), pk=pk)

    def audit(self, action: str, workflow_id: int, version: int | None):
        log_workflow_change(user=self.request.user, action=action, workflow_id=workflow_id, version=version,
                            ip=get_request_ip(self.request))


@extend_schema(responses={200: OpenApiTypes.OBJECT})
class WorkflowListView(_WorkflowView):
    def get(self, request):
        current_version("mail")  # the shipped workflow is there to copy before any run made it
        running = _running_id()
        rows = Workflow.objects.filter(subject="mail").select_related("current__published_by", "draft_by").order_by("name")
        return Response({"mode": mode("mail"), "workflows": [_summary(w, running) for w in rows]})

    @extend_schema(request=CreateSerializer, responses={201: OpenApiTypes.OBJECT})
    def post(self, request):
        data = self.body(CreateSerializer)
        if "definition" in data:
            made = editing.create_from(data["name"], data["definition"], request.user)
        else:
            source = get_object_or_404(Workflow, pk=data["copy_of"], subject="mail")
            made = editing.create(data["name"], source, request.user)
        self.audit("create", made.pk, None)
        return Response(_detail(made.pk), status=201)


@extend_schema(responses={200: OpenApiTypes.OBJECT})
class WorkflowBlocksView(_WorkflowView):
    def get(self, request):
        return Response({
            "checks": [{"key": c.key, "label": c.label, "layer": c.layer, "outputs": c.outputs,
                        "description": c.description}
                       for c in CHECKS.values()],
            "operators": graph.OPERATORS, "overs": graph.OVERS, "joins": graph.JOINS,
            "check_ways": graph.CHECK_WAYS, "max_blocks": graph.MAX_BLOCKS,
            "regex": {"key": patterns.KEY, "fields": patterns.FIELDS, "max_pattern": patterns.MAX_PATTERN},
        })


class WorkflowDetailView(_WorkflowView):
    @extend_schema(responses={200: OpenApiTypes.OBJECT})
    def get(self, request, pk: int):
        return Response(_detail(pk))

    @extend_schema(request=UpdateSerializer, responses={200: OpenApiTypes.OBJECT})
    def patch(self, request, pk: int):
        workflow, changes = self.workflow(pk), self.body(UpdateSerializer)
        editing.update(workflow, changes)
        for key, value in changes.items():
            action = {"name": "rename", "description": "describe"}.get(key, "archive" if value else "unarchive")
            self.audit(action, pk, None)
        return Response(_detail(pk))

    @extend_schema(request=None, responses={204: None})
    def delete(self, request, pk: int):
        editing.delete(self.workflow(pk))
        self.audit("delete", pk, None)
        return Response(status=204)


class WorkflowDraftView(_WorkflowView):
    @extend_schema(request=DraftSerializer, responses={200: OpenApiTypes.OBJECT})
    def put(self, request, pk: int):
        workflow = self.workflow(pk)
        data = self.body(DraftSerializer)
        revision, found = editing.save_draft(workflow, data["definition"], data["revision"], request.user)
        return Response({"revision": revision, "problems": found})


class WorkflowPublishView(_WorkflowView):
    @extend_schema(request=PublishSerializer, responses={200: OpenApiTypes.OBJECT})
    def post(self, request, pk: int):
        workflow = self.workflow(pk)
        data = self.body(PublishSerializer)
        version = editing.publish(workflow, data["revision"], data["note"], request.user)
        self.audit("publish", workflow.pk, version.number)
        return Response({"number": version.number})


@extend_schema(responses={200: OpenApiTypes.OBJECT})
class WorkflowVersionView(_WorkflowView):
    def get(self, request, pk: int, number: int):
        version = get_object_or_404(self.workflow(pk).versions.select_related("published_by"), number=number)
        return Response({"number": version.number, "definition": version.definition, "note": version.note,
                         "published_by": _name(version.published_by), "published_at": version.published_at})


class WorkflowUseView(_WorkflowView):
    @extend_schema(request=None, responses={204: None})
    def post(self, request, pk: int):
        workflow = self.workflow(pk)
        editing.use(workflow, request.user)
        self.audit("use", workflow.pk, workflow.current.number)
        return Response(status=204)


def _recent_mail_cases(user, limit: int) -> list[int]:
    """The newest finalised mail cases this user may analyse, newest first."""
    recent = (scoped_case_queryset(Case.objects.select_related("fileOrMail", "nonFileIocs"), user)
              .filter(finalized_at__isnull=False).order_by("-pk")[:limit * 4])
    return [c.pk for c in recent if road_of(c) == "mail" and has_elevated_view(user, c)][:limit]


class WorkflowTryView(_WorkflowView):
    """The saved draft, or the current definition, run on a past mail case. Nothing is written."""

    @extend_schema(request=TrySerializer, responses={200: OpenApiTypes.OBJECT})
    def post(self, request, pk: int):
        workflow = self.workflow(pk)
        data = self.body(TrySerializer)
        case_id = data["case_id"]
        cases = Case.objects.select_related("fileOrMail", "nonFileIocs")
        case = scoped_case_queryset(cases, request.user).filter(pk=case_id).first()
        # A user on their own submission is its reporter, not its analyst. One answer for all three.
        if case is None or not has_elevated_view(request.user, case) or road_of(case) != "mail":
            # the same answer for all three, with the cases this user could try instead
            return Response({"detail": "Investigation not found.", "suggestions": _recent_mail_cases(request.user, 5)},
                            status=404)
        definition = _definition(workflow, data["published"])
        found = editing.problems(definition)
        if found:
            raise editing.Refused("invalid", "The workflow has problems.", problems=found)
        return _tried(request.user, workflow, definition, lambda: from_case(case), case.results,
                      case.creation_date < timezone.now() - REPORTS_KEPT)


def _tried(user, workflow: Workflow, definition: dict, material, today: str | None, expired: bool):
    """Run the definition on the material `material()` builds, one try at a time per user. Nothing is written."""
    pending = f"workflow_try:pending:{user.pk}"
    if not cache.add(pending, 1, TRY_BUDGET_S * 4):  # expires if the worker is killed
        return Response({"detail": "Your previous try is still running."}, status=429)
    try:
        # only a try names what a text pattern found: it writes nothing, and the text is in this answer alone
        record = execute(definition, replace(material(), show_matches=True), budget_s=TRY_BUDGET_S)
    finally:
        cache.delete(pending)
    verdict, current = record.verdict, workflow.current
    return Response({
        "workflow": workflow.name,
        "version": current.number if current and current.definition == definition else None,
        "finished_at": timezone.now(), "today": today, "level": verdict.level, "score": verdict.score,
        "confidence": verdict.confidence, "points": verdict.points, "rule": verdict.rule,
        "reason": verdict.reason, "left_out": record.left_out,
        **report(definition, _rows(WorkflowRun(), record.steps)),
        "reports_expired": expired,
    })


class WorkflowTryPastedView(_WorkflowView):
    """The saved draft, or the current definition, run on a mail pasted in the request. The mail is read in this
    request and kept nowhere: no case, no run, no log of its text."""

    @extend_schema(request=TryPastedSerializer, responses={200: OpenApiTypes.OBJECT})
    def post(self, request, pk: int):
        workflow = self.workflow(pk)
        data = self.body(TryPastedSerializer)
        mail = data["mail"]
        if not isinstance(request.data.get("mail"), str) or not mail.strip():  # a number is not a mail, whatever DRF coerces
            raise ParseError("Paste the mail to try.")
        definition = _definition(workflow, data["published"])
        found = editing.problems(definition)
        if found:
            raise editing.Refused("invalid", "The workflow has problems.", problems=found)
        # a pasted mail carries the headers its writer chose: it proves no sender, as for a web upload
        return _tried(request.user, workflow, definition, lambda: from_bytes(mail.encode("utf-8", "surrogateescape")),
                      None, False)


class WorkflowReplayView(_WorkflowView):
    """Start a replay of the saved draft over the latest finalised mail cases the user may analyse."""

    @extend_schema(request=ReplaySerializer, responses={202: OpenApiTypes.OBJECT})
    def post(self, request, pk: int):
        workflow = self.workflow(pk)
        limit = self.body(ReplaySerializer)["limit"]
        definition = workflow.draft
        if definition is None and workflow.current:
            definition = workflow.current.definition
        found = editing.problems(definition)
        if found:
            raise editing.Refused("invalid", "The workflow has problems.", problems=found)
        case_ids = _recent_mail_cases(request.user, limit)
        if not case_ids:
            raise editing.Refused("empty", "There is no finalised mail case to replay it on.")
        if not cache.add(replay.pending_key(request.user.pk), 1, 1800):  # expires if the worker is killed
            return Response({"detail": "Your previous replay is still running."}, status=429)
        job = replay.start(request.user.pk, workflow.pk, case_ids)
        replay_draft.delay(job, definition, case_ids, request.user.pk)
        return Response({"job": job, "total": len(case_ids)}, status=202)


class WorkflowReplayStatusView(_WorkflowView):
    """How far a replay got, and one row per case done. Only the user who started it can read it."""

    @extend_schema(responses={200: OpenApiTypes.OBJECT})
    def get(self, request, pk: int, job: str):
        data = cache.get(replay.key(job))
        if data is None or data["user"] != request.user.pk or data["workflow"] != pk:
            raise NotFound("Replay not found.")
        return Response({k: data[k] for k in ("state", "total", "done", "rows")})
