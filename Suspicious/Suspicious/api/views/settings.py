from __future__ import annotations

import base64
from types import SimpleNamespace

from django.db import transaction
from django.db.models import Count, Max, Q
from rest_framework import generics, status
from rest_framework.exceptions import ValidationError
from rest_framework.pagination import PageNumberPagination
from rest_framework.parsers import MultiPartParser
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from api.permissions.settings import IsAdminOrCERT
from api.permissions.submissions import has_elevated_view
from api.serializers.settings import (
    WatchRuleSerializer,
    WatchRuleTrySerializer,
    AnalyzerSettingsSerializer,
    AnalyzerUpdateSerializer,
    CISOUserSerializer,
    EmailFeederStateSerializer,
    EmailFeederStateUpdateSerializer,
    ListChangeLogSerializer,
    SettingsListBulkCreateSerializer,
    SettingsListItemPatchSerializer,
)
from api.utils.settings_service import SettingsListSectionService
from common import branding
from case_handler.models import Case
from connectors.contrib.pattern_watch.matcher import case_texts, match_rule
from cortex_job.models import Analyzer, AnalyzerReport
from profiles.models import CISOProfile
from profiles.profiles_utils.scope import scoped_case_queryset
from settings.config import get_config, invalidate_cache
from settings.models import EmailFeederState, RuntimeConfig, SettingChange, WatchRule
from settings.options import OPTIONS, clean, default_of


READ_ONLY_SECTIONS = {
    "watcher_legit_domains",
    "watcher_monitored_domains",
    "ciso_users",
}


def _evidence_kinds_left_unweighted(analyzer: Analyzer, new_weight: float, active_weight: dict) -> list[str]:
    """Kinds of evidence this analyzer covers where the weight sum goes from above 0 to 0.

    A kind is known from the report types the analyzer has produced.
    ponytail: an analyzer that never ran counts as covering nothing, so only the global
    guard protects a kind whose other analyzers have no reports yet.
    """
    kinds = list(
        AnalyzerReport.objects.filter(analyzer=analyzer).values_list("type", flat=True).distinct()
    )
    if not kinds:
        return []
    others = {k: 0.0 for k in kinds}
    for kind, analyzer_id in (
        AnalyzerReport.objects.filter(type__in=kinds).values_list("type", "analyzer_id").distinct()
    ):
        others[kind] += active_weight.get(analyzer_id, 0.0)
    return sorted(
        k for k, rest in others.items()
        if rest + float(analyzer.weight) > 0 and rest + new_weight <= 0
    )


class SettingsPagination(PageNumberPagination):
    """Bounds allow/deny/analyzer list responses. Allow/deny domain lists can
    grow large; an unbounded scan + response is both a perf and a DoS risk."""

    page_size = 100
    page_size_query_param = "page_size"
    max_page_size = 1000


class SettingsListView(generics.GenericAPIView):
    """
    GET  /api/settings/list/<section>/   (paginated: {count, next, previous, results})
    POST /api/settings/list/<section>/
    """

    permission_classes = [IsAdminOrCERT]
    serializer_class = SettingsListBulkCreateSerializer
    pagination_class = SettingsPagination

    def get(self, request, section: str, *args, **kwargs):
        paginator = self.pagination_class()

        if section == "ciso_users":
            queryset = CISOProfile.objects.select_related("user").order_by("user__username")
            page = paginator.paginate_queryset(queryset, request, view=self)
            serializer = CISOUserSerializer(page, many=True)
            return paginator.get_paginated_response(serializer.data)

        data = SettingsListSectionService.list_items(section)
        page = paginator.paginate_queryset(data, request, view=self)
        return paginator.get_paginated_response(page)

    def post(self, request, section: str, *args, **kwargs):
        if section in READ_ONLY_SECTIONS:
            raise ValidationError({"detail": f"Section '{section}' is read-only."})

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        result = SettingsListSectionService.create_items(
            section=section,
            values=serializer.validated_data["values"],
            user=request.user,
        )

        return Response(result, status=status.HTTP_201_CREATED)


class SettingsListItemDeleteView(generics.GenericAPIView):
    """
    DELETE /api/settings/list/<section>/<item_id>/
    PATCH  /api/settings/list/<section>/<item_id>/   ({"include_subdomains": bool}, domains_allow only)
    """

    permission_classes = [IsAdminOrCERT]

    def patch(self, request, section: str, item_id: str, *args, **kwargs):
        if section in READ_ONLY_SECTIONS:
            raise ValidationError({"detail": f"Section '{section}' is read-only."})
        serializer = SettingsListItemPatchSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        return Response(SettingsListSectionService.update_item(
            section, item_id, serializer.validated_data, request.user))

    def delete(self, request, section: str, item_id: str, *args, **kwargs):
        if section in READ_ONLY_SECTIONS:
            raise ValidationError({"detail": f"Section '{section}' is read-only."})

        deleted_id = SettingsListSectionService.delete_item(section, item_id, request.user)
        return Response({"deleted": deleted_id})


class SettingsListHistoryView(generics.ListAPIView):
    """
    GET /api/settings/list/<section>/history/   (paginated, newest first)

    Who added / removed entries. 400 for unknown or read-only sections.
    """

    permission_classes = [IsAdminOrCERT]
    serializer_class = ListChangeLogSerializer
    pagination_class = SettingsPagination

    def get_queryset(self):
        return SettingsListSectionService.history(self.kwargs["section"])


class EmailFeederSettingsView(generics.RetrieveUpdateAPIView):
    """
    GET   /api/settings/email-feeder/
    PATCH /api/settings/email-feeder/
    """

    permission_classes = [IsAdminOrCERT]

    def get_object(self) -> EmailFeederState:
        obj, _ = EmailFeederState.objects.get_or_create(id=1)
        return obj

    def get_serializer_class(self):
        if self.request.method in ("PATCH", "PUT"):
            return EmailFeederStateUpdateSerializer
        return EmailFeederStateSerializer

    def retrieve(self, request, *args, **kwargs):
        obj = self.get_object()
        serializer = EmailFeederStateSerializer(obj)
        return Response(serializer.data)

    def patch(self, request, *args, **kwargs):
        obj = self.get_object()
        serializer = EmailFeederStateUpdateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        obj.is_running = serializer.validated_data["enabled"]
        obj.save(update_fields=["is_running", "updated_at"])

        return Response(EmailFeederStateSerializer(obj).data)


class AnalyzerSettingsListView(generics.ListAPIView):
    """
    GET /api/settings/analyzers/
    """

    permission_classes = [IsAdminOrCERT]
    serializer_class = AnalyzerSettingsSerializer
    queryset = Analyzer.objects.all().order_by("name")
    pagination_class = SettingsPagination


class AnalyzerSettingsDetailView(generics.UpdateAPIView):
    """
    PATCH /api/settings/analyzers/<analyzer_id>/
    """

    permission_classes = [IsAdminOrCERT]
    serializer_class = AnalyzerUpdateSerializer
    queryset = Analyzer.objects.all()
    lookup_url_kwarg = "analyzer_id"

    def patch(self, request, *args, **kwargs):
        analyzer = self.get_object()
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        # Scoring divides per kind of evidence (url, ip, domain, hash, file, ...), so the
        # weight must stay above 0 in total and for every kind this analyzer covers:
        # zeroing the last weighted analyzer of one kind would make that evidence score as
        # Safe. Inactive analyzers are never scheduled and so cannot hold a sum up. The
        # active rows are locked in pk order (one query, own row included, so two
        # concurrent updates serialise instead of deadlocking) and the check and the save
        # share one transaction, so two requests cannot each see the other's old weight.
        with transaction.atomic():
            if "weight" in serializer.validated_data and analyzer.is_active:
                new_weight = float(serializer.validated_data["weight"])
                locked = list(
                    Analyzer.objects.select_for_update()
                    .filter(Q(is_active=True) | Q(pk=analyzer.pk))
                    .order_by("pk")
                    .values_list("pk", "weight", "is_active")
                )
                active_weight = {pk: w for pk, w, active in locked if active and pk != analyzer.pk}
                if sum(active_weight.values()) + new_weight <= 0:
                    raise ValidationError(
                        {"weight": ["At least one active analyzer must keep a weight above 0."]}
                    )
                emptied = _evidence_kinds_left_unweighted(analyzer, new_weight, active_weight)
                if emptied:
                    raise ValidationError({"weight": [
                        "No other active analyzer would keep a weight above 0 for "
                        + ", ".join(emptied) + " evidence, which would then always score Safe."
                    ]})

            update_fields = ["last_update"]
            for field in ("weight", "tier"):
                if field in serializer.validated_data:
                    setattr(analyzer, field, serializer.validated_data[field])
                    update_fields.append(field)
            analyzer.save(update_fields=update_fields)

        return Response(AnalyzerSettingsSerializer(analyzer).data)


def _rules_with_hits():
    return WatchRule.objects.select_related("user").annotate(hit_count=Count("hits"), last_hit=Max("hits__created_at"))


class WatchRuleListView(generics.ListCreateAPIView):
    """GET, POST /api/settings/watch-rules/ (Admin and CERT). Every change lands in the list history."""

    permission_classes = [IsAdminOrCERT]
    serializer_class = WatchRuleSerializer
    pagination_class = SettingsPagination
    queryset = _rules_with_hits().order_by("-creation_date")

    def perform_create(self, serializer):
        rule = serializer.save(user=self.request.user)
        SettingsListSectionService._log("watch_rules", "added", [rule.name], self.request.user)


class WatchRuleTryView(APIView):
    """POST /api/settings/watch-rules/test/: would this rule hit that case? Nothing is written."""

    permission_classes = [IsAdminOrCERT]

    def post(self, request):
        data = WatchRuleTrySerializer(data=request.data)
        data.is_valid(raise_exception=True)
        rule = data.validated_data
        case = scoped_case_queryset(Case.objects.all(), request.user).filter(pk=rule.pop("case_id")).first()
        # a user on their own submission is its reporter, not its analyst: same answer as no such case
        if case is None or not has_elevated_view(request.user, case):
            return Response({"detail": "Investigation not found."}, status=404)
        field, excerpt = match_rule(SimpleNamespace(name="(test)", **rule), case_texts(case)) or (None, None)
        return Response({"matched": field is not None, "field": field, "excerpt": excerpt})


class WatchRuleDetailView(generics.RetrieveUpdateDestroyAPIView):
    """GET, PATCH, DELETE /api/settings/watch-rules/<id>/"""

    permission_classes = [IsAdminOrCERT]
    serializer_class = WatchRuleSerializer
    queryset = _rules_with_hits()
    http_method_names = ["get", "patch", "delete", "head", "options"]

    def perform_update(self, serializer):
        rule = serializer.save()
        SettingsListSectionService._log("watch_rules", "changed", [f"{rule.name} ({'on' if rule.enabled else 'off'})"], self.request.user)

    def perform_destroy(self, instance):
        name = instance.name
        instance.delete()
        SettingsListSectionService._log("watch_rules", "removed", [name], self.request.user)


def _option_states(keys, options=OPTIONS) -> list[dict]:
    """What the Settings page shows for each analysis option: value, default, and who changed it last."""
    rows = dict(RuntimeConfig.objects.filter(key__in=keys).order_by("id").values_list("key", "value"))
    last_ids = SettingChange.objects.filter(key__in=keys).values("key").annotate(last=Max("id")).values("last")
    last = {c.key: c for c in SettingChange.objects.filter(id__in=last_ids).select_related("user")}
    states = []
    for key in keys:
        option, change = options[key], last.get(key)
        default = default_of(option)
        value = get_config(key, default)
        value = default if value is None else value
        # The record names someone only while the stored value is still what they left.
        if change is not None and (change.reset == (key in rows) or (key in rows and rows[key] != change.new_value)):
            change = None
        if option.kind == "hours":
            try:
                value = clean(option, value)  # a partial dict reads as zeros for the missing types
            except ValueError:
                pass
        states.append({
            "key": key, "group": option.group, "label": option.label, "help": option.help, "kind": option.kind,
            "choices": option.choices, "minimum": option.minimum, "maximum": option.maximum,
            "confirm": option.confirm, "value": value, "default": default, "changed": key in rows,
            "last_change": None if change is None else {
                "user": change.user.get_username() if change.user else None,
                "at": change.created_at.isoformat(), "reset": change.reset,
            },
        })
    return states


class AnalysisOptionListView(APIView):
    """GET /api/settings/analysis/"""

    permission_classes = [IsAuthenticated, IsAdminOrCERT]

    def get(self, request):
        return Response({"options": _option_states(list(OPTIONS))})


class AnalysisOptionView(APIView):
    """
    PUT    /api/settings/analysis/<key>/   {"value": ...}
    DELETE /api/settings/analysis/<key>/   back to the default
    """

    permission_classes = [IsAuthenticated, IsAdminOrCERT]

    def put(self, request, key: str):
        option = OPTIONS.get(key)
        if option is None:
            return Response(status=status.HTTP_404_NOT_FOUND)
        try:
            if not isinstance(request.data, dict) or "value" not in request.data:
                raise ValueError("Send a value.")
            value = clean(option, request.data["value"])
        except ValueError as exc:
            return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
        with transaction.atomic():
            old = get_config(key, default_of(option))
            RuntimeConfig.objects.update_or_create(scope="backend", key=key, defaults={"value": value})
            SettingChange.objects.create(key=key, old_value=old, new_value=value, user=request.user)
            transaction.on_commit(lambda: invalidate_cache(key))
        return Response(_option_states([key])[0])

    def delete(self, request, key: str):
        option = OPTIONS.get(key)
        if option is None:
            return Response(status=status.HTTP_404_NOT_FOUND)
        with transaction.atomic():
            rows = RuntimeConfig.objects.filter(key=key)
            row = rows.order_by("-id").first()
            if row is not None:
                rows.delete()
                SettingChange.objects.create(key=key, reset=True, old_value=row.value,
                                             new_value=default_of(option), user=request.user)
            transaction.on_commit(lambda: invalidate_cache(key))
        return Response(_option_states([key])[0])


BRANDING_TEXT = {
    "company": ("Company logo",
                "Shown at the top of the mails Suspicious sends. Without one, the company name is written instead."),
    "suspicious": ("Suspicious logo", "Shown only in the reply sent when a submission has no attached mail."),
}
STORE_DOWN = {"error": "The image storage cannot be reached. Try again."}


def _branding_state(slot: str) -> dict:
    """One mail image as the page shows it. StoreUnavailable when the store fails."""
    uploaded = branding.read_image(slot)
    shown = uploaded or branding.default_image(slot)
    change = SettingChange.objects.filter(key=f"branding.{slot}").select_related("user").order_by("-id").first()
    label, help_text = BRANDING_TEXT[slot]
    return {
        "slot": slot, "label": label, "help": help_text, "uploaded": uploaded is not None,
        "image": "data:image/png;base64," + base64.b64encode(shown).decode("ascii") if shown else "",
        "last_change": None if change is None else {
            "user": change.user.get_username() if change.user else None,
            "at": change.created_at.isoformat(), "reset": change.reset,
        },
    }


class BrandingListView(APIView):
    """GET /api/settings/branding/"""

    permission_classes = [IsAuthenticated, IsAdminOrCERT]

    def get(self, request):
        try:
            return Response({"images": [_branding_state(slot) for slot in branding.SLOTS]})
        except branding.StoreUnavailable:
            return Response(STORE_DOWN, status=status.HTTP_503_SERVICE_UNAVAILABLE)


class BrandingImageView(APIView):
    """
    PUT    /api/settings/branding/<slot>/   multipart, field "file"
    DELETE /api/settings/branding/<slot>/   back to the default
    """

    permission_classes = [IsAuthenticated, IsAdminOrCERT]
    parser_classes = [MultiPartParser]

    def put(self, request, slot: str):
        if slot not in branding.SLOTS:
            return Response(status=status.HTTP_404_NOT_FOUND)
        upload = request.FILES.get("file")
        if upload is None:
            return Response({"error": "Choose an image file."}, status=status.HTTP_400_BAD_REQUEST)
        # the size is checked before the file is read into memory
        if upload.size > branding.MAX_UPLOAD_BYTES:
            return Response({"error": "The file is larger than 1 MB."}, status=status.HTTP_400_BAD_REQUEST)
        try:
            digest = branding.save_image(slot, upload.read())
            SettingChange.objects.create(key=f"branding.{slot}", new_value=digest, user=request.user)
            return Response(_branding_state(slot))
        except ValueError as exc:
            return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
        except branding.StoreUnavailable:
            return Response(STORE_DOWN, status=status.HTTP_503_SERVICE_UNAVAILABLE)

    def delete(self, request, slot: str):
        if slot not in branding.SLOTS:
            return Response(status=status.HTTP_404_NOT_FOUND)
        try:
            if branding.read_image(slot) is not None:
                branding.delete_image(slot)
                SettingChange.objects.create(key=f"branding.{slot}", reset=True, user=request.user)
            return Response(_branding_state(slot))
        except branding.StoreUnavailable:
            return Response(STORE_DOWN, status=status.HTTP_503_SERVICE_UNAVAILABLE)
