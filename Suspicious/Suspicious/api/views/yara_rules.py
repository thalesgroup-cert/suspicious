"""The YARA rules written in the web interface: list, save, try on a case. The check reads them in workflows."""
from __future__ import annotations

import re
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path

from django.core.cache import cache
from django.db import IntegrityError, transaction
from django.shortcuts import get_object_or_404
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import extend_schema
from rest_framework import serializers
from rest_framework.exceptions import Throttled, ValidationError
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from api.audit import log_yara_rule_change
from api.permissions.submissions import has_elevated_view
from api.permissions.workflows import CanManageWorkflows
from api.views.downloads import get_request_ip
from case_handler.models import Case
from profiles.profiles_utils.scope import scoped_case_queryset
from score_process.replay import road_of
from workflows.checks import yara_run
from workflows.material import from_case
from workflows.models import YaraRule, YaraRuleChange
from workflows.yara_scan import compile_rules

MAX_RULES = 200
MAX_TEXT = 20 * 1024  # bytes of one rule text
HISTORY = 50
MAX_STRINGS = 100  # patterns of one rule text
_STRING = re.compile(r"\$\w*\s*=(?!=)")
# comments, quoted text and regexes, in the order YARA reads them: none of them defines a string
_LITERAL = re.compile(r'(//[^\n]*|/\*.*?\*/)|"(?:\\.|[^"\\\n])*"|/(?:\\.|[^/\\\n])+/', re.DOTALL)
TRIAL = Path(__file__).resolve().parents[2] / "workflows" / "yara_trial.py"
TRIAL_SECONDS = 6  # the whole trial process, its start included


def _refuse(detail: str):
    raise ValidationError({"detail": detail[:300]})


def _compiled(text: str):
    """The rules of a text, or the reason it cannot be saved. The reason quotes only what its writer sent. They are
    tried in a process that can be killed first: this one has no way to stop a compile."""
    data = text.encode("utf-8", "replace")
    if len(data) > MAX_TEXT:
        _refuse(f"A rule text is at most {MAX_TEXT // 1024} KB.")
    bare = _LITERAL.sub(lambda m: " " if m[1] else '""', text)
    if len(_STRING.findall(bare)) > MAX_STRINGS:
        _refuse(f"A rule text holds at most {MAX_STRINGS} strings. Split it into several rules.")
    try:
        trial = subprocess.run(  # noqa: S603  # fixed command; the rule text only goes in on stdin
            [sys.executable, "-I", str(TRIAL)], input=data, capture_output=True, timeout=TRIAL_SECONDS)
    except subprocess.TimeoutExpired:
        trial = None
    if trial is not None and trial.returncode == 2:
        # "line 0" is yara having no line to name, as when the rule ends too early.
        _refuse("The rule does not compile: " + trial.stdout.decode("utf-8", "replace").strip().removeprefix("line 0: "))
    if trial is None or trial.returncode != 0:
        _refuse("The rule needs too much time or memory. Shorten its patterns or use fewer of them.")
    if trial.stdout.strip() == b"0":
        _refuse("The text holds no rule.")
    return compile_rules(text)


@contextmanager
def _one_at_a_time(user):
    """A trial holds a web worker: one per user."""
    key = f"yara_try:pending:{user.pk}"
    if not cache.add(key, 1, 120):  # expires if the worker is killed
        raise Throttled(detail="Your previous rule is still being checked.")
    try:
        yield
    finally:
        cache.delete(key)


class RuleSerializer(serializers.Serializer):
    # shown beside every match as web/<name>/<rule>: letters, digits, spaces, dots, dashes and underscores only
    name = serializers.RegexField(r"^[\w .-]+\Z", max_length=100)
    text = serializers.CharField(trim_whitespace=False)
    enabled = serializers.BooleanField(default=True)


class ChangeSerializer(serializers.Serializer):
    revision = serializers.IntegerField(min_value=1)
    name = serializers.RegexField(r"^[\w .-]+\Z", max_length=100, required=False)
    text = serializers.CharField(required=False, trim_whitespace=False)
    enabled = serializers.BooleanField(required=False)


class TrySerializer(serializers.Serializer):
    text = serializers.CharField(trim_whitespace=False)
    case_id = serializers.IntegerField(min_value=1)


def _summary(rule: YaraRule) -> dict:
    return {"id": rule.pk, "name": rule.name, "enabled": rule.enabled, "revision": rule.revision,
            "updated_by": rule.updated_by.username if rule.updated_by else None, "updated_at": rule.updated_at}


def _detail(rule: YaraRule) -> dict:
    changes = rule.changes.order_by("-id")[:HISTORY]
    return {**_summary(rule), "text": rule.text, "history": [
        {"action": c.action, "by": c.by_name or None, "at": c.at, "name": c.name, "text": c.text,
         "enabled": c.enabled} for c in changes]}


class _RuleView(APIView):
    permission_classes = [IsAuthenticated, CanManageWorkflows]

    def body(self, serializer_class):
        serializer = serializer_class(data=self.request.data)
        serializer.is_valid(raise_exception=True)
        return serializer.validated_data

    def record(self, rule: YaraRule, action: str) -> None:
        YaraRuleChange.objects.create(rule=rule, rule_number=rule.pk, by_name=self.request.user.username, name=rule.name, text=rule.text, enabled=rule.enabled,
                                      action=action, by=self.request.user)
        log_yara_rule_change(user=self.request.user, action=action, rule_id=rule.pk, ip=get_request_ip(self.request))


def _taken() -> Response:
    return Response({"detail": "A rule of this name exists."}, status=400)


class YaraRuleListView(_RuleView):
    @extend_schema(responses={200: OpenApiTypes.OBJECT})
    def get(self, request):
        rules = YaraRule.objects.select_related("updated_by").order_by("name")
        return Response({"rules": [_summary(r) for r in rules], "max_rules": MAX_RULES, "max_text": MAX_TEXT})

    @extend_schema(request=RuleSerializer, responses={201: OpenApiTypes.OBJECT})
    def post(self, request):
        data = self.body(RuleSerializer)
        with _one_at_a_time(request.user):
            _compiled(data["text"])
        # ponytail: two saves at once can pass the cap by one; a lock row if it ever matters
        if YaraRule.objects.count() >= MAX_RULES:
            return Response({"detail": f"There are {MAX_RULES} rules already."}, status=400)
        try:
            with transaction.atomic():
                rule = YaraRule.objects.create(updated_by=request.user, **data)
                self.record(rule, "created")
        except IntegrityError:
            return _taken()
        return Response(_detail(rule), status=201)


class YaraRuleDetailView(_RuleView):
    @extend_schema(responses={200: OpenApiTypes.OBJECT})
    def get(self, request, pk: int):
        return Response(_detail(get_object_or_404(YaraRule, pk=pk)))

    @extend_schema(request=ChangeSerializer, responses={200: OpenApiTypes.OBJECT})
    def patch(self, request, pk: int):
        data = self.body(ChangeSerializer)
        revision = data.pop("revision")
        if "text" in data:
            with _one_at_a_time(request.user):
                _compiled(data["text"])
        try:
            with transaction.atomic():
                rule = get_object_or_404(YaraRule.objects.select_for_update(), pk=pk)
                if rule.revision != revision:
                    return Response({"detail": "The rule was changed by someone else. Open it again."}, status=409)
                changed = {k: v for k, v in data.items() if getattr(rule, k) != v}
                if changed:
                    for field, value in changed.items():
                        setattr(rule, field, value)
                    rule.revision += 1
                    rule.updated_by = request.user
                    rule.save()
                    switched = "enabled" if rule.enabled else "disabled"
                    self.record(rule, switched if list(changed) == ["enabled"] else "changed")
        except IntegrityError:
            return _taken()
        return Response(_detail(rule))

    @extend_schema(responses={204: None})
    def delete(self, request, pk: int):
        with transaction.atomic():
            rule = get_object_or_404(YaraRule.objects.select_for_update(), pk=pk)
            self.record(rule, "deleted")
            rule.delete()
        return Response(status=204)


class YaraRuleTryView(_RuleView):
    """A draft rule, alone, on a past mail case. Nothing is written."""

    @extend_schema(request=TrySerializer, responses={200: OpenApiTypes.OBJECT})
    def post(self, request):
        data = self.body(TrySerializer)
        cases = Case.objects.select_related("fileOrMail", "nonFileIocs")
        case = scoped_case_queryset(cases, request.user).filter(pk=data["case_id"]).first()
        # as trying a workflow: a user on their own submission is its reporter, one answer for all three
        if case is None or not has_elevated_view(request.user, case) or road_of(case) != "mail":
            return Response({"detail": "Investigation not found."}, status=404)
        with _one_at_a_time(request.user):
            rules = _compiled(data["text"])
            material = from_case(case)
            if material.msg is None:
                return Response({"detail": f"The mail could not be read: {material.error}."}, status=400)
            results = yara_run(material, [("draft", rules)])
        return Response({
            "matched": any(r.outputs.get("matches") for r in results),
            "results": [{"item": r.item.label if r.item else "", "status": r.status, "detail": r.detail,
                         "matches": r.outputs.get("matches", 0)} for r in results],
        })
