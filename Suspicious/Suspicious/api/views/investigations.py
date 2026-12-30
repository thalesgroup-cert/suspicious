from __future__ import annotations

import logging
import os


from django.db import transaction
from django.db.models import Q
from django.utils import timezone
from drf_spectacular.utils import OpenApiParameter, OpenApiResponse, extend_schema
from rest_framework import status
from rest_framework.exceptions import NotFound
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from ai_model import ledger
from case_handler.exercise import set_exercise
from case_handler.lifecycle import IllegalTransition, LifecycleState, transition
from case_handler.models import Case, Result
from common.mail_limits import NOT_ANALYZED
from cortex_job.cortex_utils.case_targets import collect_case_targets
from cortex_job.cortex_utils.cortex_and_job_management import CortexJob
from tasp.tasks import AI_ARCHIVE_INTENT, dispatch_case_analysis
from api.permissions.has_perm import HasPerm
from api.utils.analyzer_reports import reports_for_case
from api.utils.investigation_pagination import InvestigationPagination
from api.serializers.investigations import (
    InvestigationExerciseSerializer,
    API_RESULT_TO_INTERNAL,
    API_STATUS_TO_INTERNAL,
    BulkCaseIdsSerializer,
    BulkVerdictRequestSerializer,
    InvestigationDetailsSerializer,
    InvestigationGlobalEditRequestSerializer,
    InvestigationListQuerySerializer,
    InvestigationRowSerializer,
)
from connectors.base import EVENT_CASE_MODIFIED
from connectors.contrib.ai_model.mailtext import mail_archive_for
from connectors.contrib.case_search.service import search_case_ids
from connectors.dispatch import emit
from profiles.profiles_utils.scope import scoped_case_queryset
from profiles.roles import has_role_permission


CASE_LIST_SELECT_RELATED = (
    "reporter",
    "fileOrMail",
    "fileOrMail__file",
    "fileOrMail__mail",
    "nonFileIocs",
    "nonFileIocs__url",
    "nonFileIocs__ip",
    "nonFileIocs__hash",
    "observable_group",
)

CASE_DETAIL_SELECT_RELATED = (
    "reporter",
    "last_update_by",
    "fileOrMail",
    "fileOrMail__file",
    "fileOrMail__mail",
    "nonFileIocs",
    "nonFileIocs__url",
    "nonFileIocs__ip",
    "nonFileIocs__hash",
    "observable_group",
)


def user_is_investigator(user) -> bool:
    return has_role_permission(user, "investigate")


logger = logging.getLogger(__name__)


def _apply_verdict(case: Case, user, validated: dict, *, notify_reporter: bool = True) -> None:
    case.final_score = validated["score"]
    case.final_confidence = validated["confidence"]
    case.results = API_RESULT_TO_INTERNAL[validated["classification"]]
    case.last_update_by = user
    case.reviewed_by = user
    case.reviewed_at = timezone.now()
    # The stored explanation described the previous verdict: drop it so a
    # stale "why" is never emailed / shown after an analyst override.
    case.verdict_explanation = None
    case.save(
        update_fields=[
            "final_score",
            "final_confidence",
            "results",
            "verdict_explanation",
            "last_update_by",
            "reviewed_by",
            "reviewed_at",
            "last_update",
        ]
    )
    _record_verdict(case, user, case.results)
    # The reporter's review email rides on this event; every other subscriber (search index, SIEM) still needs it.
    emit(EVENT_CASE_MODIFIED, case, exclude=() if notify_reporter else ("smtp_notify",))


def _record_verdict(case: Case, user, label_class: str) -> None:
    """The analyst verdict row of the label ledger (ruling D6); its failure never fails the verdict.
    Its own savepoint: a DB error rolls back the ledger write only, not a caller's transaction."""
    try:
        with transaction.atomic():
            if ledger.enabled():
                ledger.record_verdict(case, user, label_class)
    except Exception as exc:  # noqa: BLE001 -- the ledger is provenance, the verdict is saved
        logger.warning("label ledger verdict row not written for case %s: %s", case.pk, type(exc).__name__)


def _redo_analysis(case: Case) -> tuple[int, dict]:
    """Reset a finalised case and queue its analyzers again; (http status, body)."""
    if case.lifecycle_state not in (LifecycleState.FINALIZED, LifecycleState.CONTESTED):
        return status.HTTP_409_CONFLICT, {"detail": "Case is still being analyzed."}

    if case.description == NOT_ANALYZED:
        return status.HTTP_400_BAD_REQUEST, {"detail": NOT_ANALYZED}

    targets = collect_case_targets(case)
    if not targets:
        return status.HTTP_400_BAD_REQUEST, {"detail": "No analyzable artifacts on this case."}

    if any(data_type == "file" and not os.path.isfile(CortexJob.get_data_value(instance, "file"))
           for instance, data_type in targets):
        return status.HTTP_400_BAD_REQUEST, {
            "detail": "A file of this case is no longer on the server. Submit it again to analyze it."}

    try:
        transition(case, LifecycleState.ANALYZING)
    except IllegalTransition:
        return status.HTTP_409_CONFLICT, {"detail": "Case is still being analyzed."}

    case.results = Result.INCONCLUSIVE
    case.score = 0
    case.final_score = 0
    case.description = ""
    case.verdict_explanation = None
    case.reviewed_by = None  # the verdict a reviewer saw is gone
    case.reviewed_at = None
    case.save(update_fields=[
        "results", "score", "final_score", "description", "verdict_explanation",
        "reviewed_by", "reviewed_at",
    ])

    intents = [
        (f"{instance._meta.app_label}.{instance._meta.model_name}", instance.pk, data_type)
        for instance, data_type in targets
    ]
    # A first submission hands a mail with a readable archive to the AI classifier as its last intent
    # (gsubmission._defer_launch); a redo must too, or a case whose first AI job failed (the inference
    # server was down) stays "analysis incomplete" however often it is redone.
    archive = mail_archive_for(case)
    if archive is not None and archive.archive is not None:
        intents.append((f"{archive._meta.app_label}.{archive._meta.model_name}", archive.pk, AI_ARCHIVE_INTENT))
    dispatch_case_analysis.delay(case.id, intents)
    return status.HTTP_202_ACCEPTED, {"status": "queued", "dispatched": len(intents)}


class IsCaseEditor(HasPerm):
    """CERT and Admin edit case details; a CISO reads and challenges but does not edit."""
    perm = "edit_case"


class IsInvestigator(HasPerm):
    perm = "investigate"



def _dedup_analyzer_reports(reports) -> list:
    """
    Keep only the most recent AnalyzerReport per (analyzer_id, target_key); a newer report that failed or is still
    running does not replace an older one that succeeded (cortex_job.cortex_utils.latest).

    The queryset is already ordered by -creation_date, -pk so the first
    occurrence of each key is the newest. We preserve that order in the
    returned list so the caller doesn't need to re-sort.

    target_key is the first non-null FK among url/domain/mail/hash/file/ip/
    mail_body/mail_header: same priority as resolve_analyzer_report_target.
    """
    def _target_key(r) -> tuple:
        for attr, label in (
            ("url_id",         "url"),
            ("domain_id",      "domain"),
            ("mail_id",        "mail"),
            ("hash_id",        "hash"),
            ("file_id",        "file"),
            ("ip_id",          "ip"),
            ("mail_body_id",   "mail_body"),
            ("mail_header_id", "mail_header"),
        ):
            val = getattr(r, attr, None)
            if val:
                return (label, val)
        return ("unknown", None)

    from cortex_job.cortex_utils.latest import newest_per_key

    return newest_per_key(reports, lambda r: (r.analyzer_id, _target_key(r)))


def apply_case_filters(queryset, filters: dict, *, group_is_unknown: bool = False):
    """The status, type, result and date filters shared by the Investigations and Submissions lists.

    group_is_unknown: a multi-indicator case counts as type UNKNOWN (the Submissions list shows it so)."""
    status_filter = filters.get("status", "ALL")
    type_filter = filters.get("type", "ALL")
    result_filter = filters.get("result", "ALL")
    from_date = filters.get("from_date")
    to_date = filters.get("to_date")

    if status_filter != "ALL":
        if status_filter == "UNKNOWN":
            queryset = queryset.exclude(status__in=API_STATUS_TO_INTERNAL.values())
        else:
            queryset = queryset.filter(status=API_STATUS_TO_INTERNAL[status_filter])

    if type_filter != "ALL":
        if type_filter == "FILE":
            queryset = queryset.filter(fileOrMail__file_id__isnull=False)
        elif type_filter == "MAIL":
            queryset = queryset.filter(fileOrMail__mail_id__isnull=False)
        elif type_filter == "URL":
            queryset = queryset.filter(nonFileIocs__url_id__isnull=False)
        elif type_filter == "IP":
            queryset = queryset.filter(nonFileIocs__ip_id__isnull=False)
        elif type_filter == "HASH":
            queryset = queryset.filter(nonFileIocs__hash_id__isnull=False)
        elif type_filter == "IOC":
            queryset = queryset.filter(observable_group_id__isnull=False)
        elif type_filter == "UNKNOWN":
            queryset = queryset.filter(
                fileOrMail__file_id__isnull=True,
                fileOrMail__mail_id__isnull=True,
                nonFileIocs__url_id__isnull=True,
                nonFileIocs__ip_id__isnull=True,
                nonFileIocs__hash_id__isnull=True,
            )
            if not group_is_unknown:
                queryset = queryset.filter(observable_group_id__isnull=True)

    if result_filter != "ALL":
        if result_filter == "UNKNOWN":
            queryset = queryset.exclude(results__in=API_RESULT_TO_INTERNAL.values())
        elif result_filter in API_RESULT_TO_INTERNAL:
            queryset = queryset.filter(results=API_RESULT_TO_INTERNAL[result_filter])

    if from_date:
        queryset = queryset.filter(creation_date__date__gte=from_date)

    if to_date:
        queryset = queryset.filter(creation_date__date__lte=to_date)
    return queryset


class InvestigationAccessMixin:
    def get_case_list_queryset(self):
        # prefetch the group artifacts so get_case_info_value's IOC branch
        # doesn't fire 2 queries per row on a list page of IOC cases.
        return scoped_case_queryset(
            Case.objects.select_related(*CASE_LIST_SELECT_RELATED).prefetch_related(
                "observable_group__artifacts__url",
                "observable_group__artifacts__ip",
                "observable_group__artifacts__hash",
                "observable_group__artifacts__domain",
                "watch_hits",
            ),
            self.request.user,
        )

    def get_case_detail_queryset(self):
        return scoped_case_queryset(
            Case.objects.select_related(
                *CASE_DETAIL_SELECT_RELATED, "ai_assessment", "campaign_membership__campaign"
            )
            .defer("ai_assessment__campaign_embedding")
            .prefetch_related(
                "fileOrMail__mail__mail_attachments",
                "fileOrMail__mail__mail_artifacts",
                "fileOrMail__mail__mail_artifacts__artifactIsUrl",
                "fileOrMail__mail__mail_artifacts__artifactIsIp",
                "fileOrMail__mail__mail_artifacts__artifactIsHash",
                "fileOrMail__mail__mail_artifacts__artifactIsDomain",
                "fileOrMail__mail__mail_artifacts__artifactIsMailAddress",
                "watch_hits",
            ),
            self.request.user,
        )

    def get_case_or_404(self, case_id: int) -> Case:
        try:
            return self.get_case_detail_queryset().get(pk=case_id)
        except Case.DoesNotExist as exc:
            raise NotFound("Investigation not found.") from exc

    def get_analyzer_reports_queryset(self, obj: Case):
        # reports_for_case() builds the same filter/select_related/order_by
        # queryset (no .distinct(): every filter is a plain equality/IN on
        # AnalyzerReport's own FK columns and every select_related relation is
        # forward FK/O2O, so it can't fan out into duplicate rows).
        # _dedup_analyzer_reports() de-dupes per (analyzer, target) in Python.
        return _dedup_analyzer_reports(reports_for_case(obj, defer_full=True))

    def filter_case_queryset(self, queryset, validated_filters: dict):
        search = validated_filters.get("search")
        exercise_filter = validated_filters.get("exercise", "ALL")
        ordering = validated_filters.get("ordering", "-creation_date")

        if search:
            # ── ID search ────────────────────────────────────────────────────
            id_q = Q(pk=int(search)) if search.strip().isdigit() else Q()

            es_ids = search_case_ids(search)
            if es_ids is not None:
                # ES answered: the text match is a plain pk filter (no joins, no distinct).
                queryset = queryset.filter(id_q | Q(pk__in=es_ids))
            else:
                # ── Text search across all meaningful string fields ───────────
                text_q = (
                    Q(description__icontains=search)
                    | Q(reporter__email__icontains=search)
                    | Q(reporter__username__icontains=search)
                    | Q(fileOrMail__mail__subject__icontains=search)
                    | Q(fileOrMail__file__file_path__icontains=search)
                    | Q(nonFileIocs__url__address__icontains=search)
                    | Q(nonFileIocs__ip__address__icontains=search)
                    | Q(nonFileIocs__hash__value__icontains=search)
                    | Q(observable_group__artifacts__url__address__icontains=search)
                    | Q(observable_group__artifacts__ip__address__icontains=search)
                    | Q(observable_group__artifacts__hash__value__icontains=search)
                    | Q(observable_group__artifacts__domain__value__icontains=search)
                )

                # .distinct(): observable_group__artifacts is a reverse FK, so the
                # join fans a group case out to one row per indicator.
                queryset = queryset.filter(id_q | text_q).distinct()

        queryset = apply_case_filters(queryset, validated_filters)

        if exercise_filter != "ALL":
            queryset = queryset.filter(is_exercise=exercise_filter == "true")

        reviewed = validated_filters.get("reviewed", "ALL")
        if reviewed != "ALL":
            queryset = queryset.filter(reviewed_at__isnull=(reviewed == "false"))

        if ordering == "id":
            queryset = queryset.order_by("pk")
        elif ordering == "-id":
            queryset = queryset.order_by("-pk")
        elif ordering == "creation_date":
            queryset = queryset.order_by("creation_date", "pk")
        elif ordering == "status":
            queryset = queryset.order_by("status", "-creation_date")
        elif ordering == "-status":
            queryset = queryset.order_by("-status", "-creation_date")
        elif ordering == "result":
            queryset = queryset.order_by("results", "-creation_date")
        elif ordering == "-result":
            queryset = queryset.order_by("-results", "-creation_date")
        else:
            queryset = queryset.order_by("-creation_date", "-pk")

        # No .distinct() needed: every relation touched above (fileOrMail,
        # nonFileIocs, and their file/mail/url/ip/hash children) is a
        # forward FK or O2O from Case's side, never reverse/M2M, so a Case
        # row can't fan out into duplicates through these joins. distinct()
        # here was forcing MySQL to sort/dedupe the whole joined result set
        # before LIMIT applied: measured ~1.6s wasted per page on a 41k-row
        # table for zero effect.
        return queryset


@extend_schema(
    tags=["Investigations"],
    parameters=[
        OpenApiParameter(name="page", type=int, location=OpenApiParameter.QUERY),
        OpenApiParameter(name="page_size", type=int, location=OpenApiParameter.QUERY),
        OpenApiParameter(name="search", type=str, location=OpenApiParameter.QUERY),
        OpenApiParameter(name="status", type=str, location=OpenApiParameter.QUERY),
        OpenApiParameter(name="type", type=str, location=OpenApiParameter.QUERY),
        OpenApiParameter(name="from_date", type=str, location=OpenApiParameter.QUERY),
        OpenApiParameter(name="to_date", type=str, location=OpenApiParameter.QUERY),
        OpenApiParameter(name="ordering", type=str, location=OpenApiParameter.QUERY),
        OpenApiParameter(name="result",   type=str, location=OpenApiParameter.QUERY),
        OpenApiParameter(name="sort_field", type=str, location=OpenApiParameter.QUERY),
    ],
    responses={
        200: OpenApiResponse(description="Paginated investigation list."),
        403: OpenApiResponse(description="Not authorized."),
    },
)
class InvestigationListView(InvestigationAccessMixin, APIView):
    permission_classes = [IsAuthenticated, IsInvestigator]
    pagination_class = InvestigationPagination

    def get(self, request):
        filter_serializer = InvestigationListQuerySerializer(data=request.query_params)
        filter_serializer.is_valid(raise_exception=True)

        queryset = self.filter_case_queryset(
            self.get_case_list_queryset(),
            filter_serializer.validated_data,
        )

        paginator = self.pagination_class()
        page = paginator.paginate_queryset(queryset, request, view=self)

        serializer = InvestigationRowSerializer(page, many=True, context={"request": request})
        return paginator.get_paginated_response(serializer.data)


@extend_schema(
    tags=["Investigations"],
    responses={
        200: InvestigationDetailsSerializer,
        403: OpenApiResponse(description="Not authorized."),
        404: OpenApiResponse(description="Investigation not found."),
    },
)
class InvestigationDetailsView(InvestigationAccessMixin, APIView):
    permission_classes = [IsAuthenticated, IsInvestigator]

    def get(self, request, case_id: int):
        obj = self.get_case_or_404(case_id)
        analyzer_reports_qs = self.get_analyzer_reports_queryset(obj)

        serializer = InvestigationDetailsSerializer(
            obj,
            context={
                "request": request,
                "analyzer_reports_qs": analyzer_reports_qs,
            },
        )
        return Response(serializer.data, status=status.HTTP_200_OK)


@extend_schema(
    tags=["Investigations"],
    request=InvestigationGlobalEditRequestSerializer,
    responses={
        200: InvestigationDetailsSerializer,
        400: OpenApiResponse(description="Validation error."),
        403: OpenApiResponse(description="Not authorized."),
        404: OpenApiResponse(description="Investigation not found."),
    },
)
class InvestigationGlobalEditView(InvestigationAccessMixin, APIView):
    permission_classes = [IsAuthenticated, IsCaseEditor]

    def patch(self, request, case_id: int):
        obj = self.get_case_or_404(case_id)

        payload = InvestigationGlobalEditRequestSerializer(data=request.data)
        payload.is_valid(raise_exception=True)

        _apply_verdict(obj, request.user, payload.validated_data)

        analyzer_reports_qs = self.get_analyzer_reports_queryset(obj)
        serializer = InvestigationDetailsSerializer(
            obj,
            context={
                "request": request,
                "analyzer_reports_qs": analyzer_reports_qs,
            },
        )
        return Response(serializer.data, status=status.HTTP_200_OK)


@extend_schema(
    tags=["Investigations"],
    responses={
        202: OpenApiResponse(description="Analysis redispatched."),
        400: OpenApiResponse(description="No analyzable artifacts on this case."),
        403: OpenApiResponse(description="Not authorized."),
        404: OpenApiResponse(description="Investigation not found."),
        409: OpenApiResponse(description="Case is still being analyzed."),
    },
)
class InvestigationRedoAnalysisView(InvestigationAccessMixin, APIView):
    permission_classes = [IsAuthenticated, IsInvestigator]

    def post(self, request, case_id: int):
        code, body = _redo_analysis(self.get_case_or_404(case_id))
        return Response(body, status=code)


class _BulkView(InvestigationAccessMixin, APIView):
    """One request, many cases, each handled on its own: a failure never rolls back the rest."""
    permission_classes = [IsAuthenticated, IsCaseEditor]
    serializer_class = BulkCaseIdsSerializer

    def post(self, request):
        payload = self.serializer_class(data=request.data)
        payload.is_valid(raise_exception=True)
        ids = payload.validated_data["case_ids"]
        cases = scoped_case_queryset(Case.objects.filter(pk__in=ids), request.user).in_bulk()
        results = []
        for case_id in ids:
            case = cases.get(case_id)
            if case is None:
                results.append({"case_id": case_id, "outcome": "failed", "detail": "Investigation not found."})
                continue
            try:
                results.append({"case_id": case_id, **self.apply(case, request.user, payload.validated_data)})
            except Exception:
                logger.exception("Bulk edit failed for case %s", case_id)
                results.append({"case_id": case_id, "outcome": "failed", "detail": "Unexpected error."})
        return Response({"results": results}, status=status.HTTP_200_OK)


@extend_schema(tags=["Investigations"], request=BulkVerdictRequestSerializer,
               responses={200: OpenApiResponse(description="Per-case outcome."),
                          400: OpenApiResponse(description="Validation error.")})
class InvestigationBulkVerdictView(_BulkView):
    serializer_class = BulkVerdictRequestSerializer

    def apply(self, case, user, validated) -> dict:
        _apply_verdict(case, user, validated, notify_reporter=validated["notify_reporters"])
        logger.info("Bulk verdict by %s on case %s: %s", user.username, case.id, validated["classification"])
        return {"outcome": "updated"}


@extend_schema(tags=["Investigations"], request=BulkCaseIdsSerializer,
               responses={200: OpenApiResponse(description="Per-case outcome."),
                          400: OpenApiResponse(description="Validation error.")})
class InvestigationBulkRedoView(_BulkView):
    def apply(self, case, user, validated) -> dict:
        code, body = _redo_analysis(case)
        if code == status.HTTP_202_ACCEPTED:
            return {"outcome": "queued"}
        return {"outcome": "skipped", "detail": body["detail"]}


@extend_schema(
    tags=["Investigations"],
    request=InvestigationExerciseSerializer,
    responses={200: InvestigationExerciseSerializer, 400: OpenApiResponse(description="Invalid payload."),
               403: OpenApiResponse(description="Not authorized."), 404: OpenApiResponse(description="Not found.")},
    description="Mark a case as a phishing exercise (true), as a real report (false), or hand it back to the "
                "automatic rule (null: a link, sender or domain of the campaign list makes it an exercise).",
)
class InvestigationExerciseView(InvestigationAccessMixin, APIView):
    permission_classes = [IsAuthenticated, IsInvestigator]

    def put(self, request, case_id: int):
        case = self.get_case_or_404(case_id)
        body = InvestigationExerciseSerializer(data=request.data)
        body.is_valid(raise_exception=True)
        set_exercise(case, body.validated_data["is_exercise"], request.user)
        return Response({"is_exercise": case.is_exercise, "exercise_source": case.exercise_source,
                         "exercise_domain": case.exercise_domain})
