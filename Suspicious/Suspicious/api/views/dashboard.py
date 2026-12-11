from urllib.parse import quote

import django_filters
from django.core.cache import cache
from django.db.models import Sum
from django.db.models.functions import Coalesce
from django_filters.rest_framework import DjangoFilterBackend
from drf_spectacular.utils import OpenApiParameter, extend_schema
from rest_framework import generics
from rest_framework.pagination import LimitOffsetPagination
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from api.permissions.dashboard_scope import may_see_names, resolve_scope, scope_options
from api.permissions.settings import IsAdminOrCERT

from dashboard.models import (
    MonthlyCasesSummary,
    MonthlyReporterStats,
    TotalCasesStats,
    UserCasesMonthlyStats,
)
from dashboard.dash_utils.regional import summarise
from api.serializers.dashboard import (
    DashboardSummaryQuerySerializer,
    DashboardScopesResponseSerializer,
    DashboardSummaryResponseSerializer,
    MonthlyCasesSummaryAggregateSerializer,
    MonthlyCasesSummarySerializer,
    MonthlyReporterStatsSerializer,
    TotalCasesStatsSerializer,
    UserCasesMonthlyStatsAggregateRowSerializer,
    UserCasesMonthlyStatsSerializer,
)
from api.views.filters import (
    MonthlyCasesSummaryFilter,
    MonthlyReporterStatsFilter,
    TotalCasesStatsFilter,
)
from api.views.mixins import MonthYearQueryMixin

DASHBOARD_CACHE_TTL = 120


class DashboardLimitOffsetPagination(LimitOffsetPagination):
    default_limit = 100
    max_limit = 1000


# The limits MonthYearQueryMixin and the summary serializer enforce; declared so a client does not send what is refused.
MONTH_PARAM = OpenApiParameter("month", {"type": "integer", "minimum": 1, "maximum": 12}, OpenApiParameter.QUERY, required=True)
YEAR_PARAM = OpenApiParameter("year", {"type": "integer", "minimum": 2000, "maximum": 2100}, OpenApiParameter.QUERY, required=True)

class UserCasesMonthlyStatsFilter(django_filters.FilterSet):
    month = django_filters.CharFilter(field_name="month", required=True)
    year = django_filters.CharFilter(field_name="year", required=True)
    user = django_filters.NumberFilter(field_name="user")

    class Meta:
        model = UserCasesMonthlyStats
        fields = ["user", "month", "year"]


def summary_cache_key(month, year, groups, include_names) -> str:
    # Each group is quoted, so "," / "|" inside a name cannot collide with the separator.
    groups_key = "ALL" if groups is None else ",".join(quote(g, safe="") for g in groups)
    return f"dashboard:summary:v2:{year}:{month}:{groups_key}:{int(include_names)}"


class DashboardSummaryView(APIView):
    permission_classes = [IsAuthenticated]

    @extend_schema(
        parameters=[
            MONTH_PARAM,
            YEAR_PARAM,
            OpenApiParameter(
                "scope",
                str,
                OpenApiParameter.QUERY,
                required=False,
                description=(
                    "Dashboard scope: ALL, OWN_COUNTRY, OWN_SCOPE (CISO), COUNTRY:<CC> or "
                    "REGION:<NAME>. Defaults to the caller's default from /api/dashboard/scopes/. "
                    "Data is filtered to cases whose reporter is in the scope; a scope outside "
                    "the caller's role returns 403."
                ),
            ),
        ],
        responses=DashboardSummaryResponseSerializer,
        description="Return the live dashboard summary for a month, year and scope.",
    )
    def get(self, request):
        query = DashboardSummaryQuerySerializer(data=request.query_params)
        query.is_valid(raise_exception=True)

        month = query.validated_data["month"]
        year = query.validated_data["year"]
        scope = resolve_scope(request.user, query.validated_data.get("scope"))
        include_names = may_see_names(request.user, scope)

        cache_key = summary_cache_key(month, year, scope.groups, include_names)
        summary = cache.get(cache_key)
        if summary is None:
            summary = summarise(month, year, scope.groups, include_names=include_names)
            cache.set(cache_key, summary, DASHBOARD_CACHE_TTL)

        payload = {
            "month": month,
            "year": year,
            "scope": {"key": scope.key, "label": scope.label},
            **summary,
        }
        return Response(DashboardSummaryResponseSerializer(instance=payload).data)


class DashboardScopesView(APIView):
    permission_classes = [IsAuthenticated]

    @extend_schema(
        responses=DashboardScopesResponseSerializer,
        description="Dashboard scopes the caller may request, and their default.",
    )
    def get(self, request):
        default, options = scope_options(request.user)
        payload = {
            "default": default,
            "options": [{"key": o.key, "label": o.label} for o in options],
        }
        return Response(DashboardScopesResponseSerializer(instance=payload).data)


class MonthlyCasesSummaryListView(generics.ListAPIView):
    permission_classes = [IsAuthenticated]
    queryset = MonthlyCasesSummary.objects.all()
    serializer_class = MonthlyCasesSummarySerializer
    filter_backends = [DjangoFilterBackend]
    filterset_class = MonthlyCasesSummaryFilter
    pagination_class = DashboardLimitOffsetPagination


class MonthlyReporterStatsListView(generics.ListAPIView):
    permission_classes = [IsAuthenticated]
    queryset = MonthlyReporterStats.objects.all()
    serializer_class = MonthlyReporterStatsSerializer
    filter_backends = [DjangoFilterBackend]
    filterset_class = MonthlyReporterStatsFilter
    pagination_class = DashboardLimitOffsetPagination


class TotalCasesStatsListView(generics.ListAPIView):
    permission_classes = [IsAuthenticated]
    queryset = TotalCasesStats.objects.all()
    serializer_class = TotalCasesStatsSerializer
    filter_backends = [DjangoFilterBackend]
    filterset_class = TotalCasesStatsFilter
    pagination_class = DashboardLimitOffsetPagination


class UserCasesMonthlyStatsListView(generics.ListAPIView):
    """List per-user monthly stats. month + year are required filters
    to prevent unbounded scans (e.g. from Power BI imports).

    Per-user breakdowns name individual analysts and their case volumes,
    so access is limited to Admin/CERT: regular reporters only ever see
    org-wide aggregates, never colleague-level figures.
    """
    permission_classes = [IsAdminOrCERT]
    queryset = UserCasesMonthlyStats.objects.select_related("user").all()
    serializer_class = UserCasesMonthlyStatsSerializer
    filter_backends = [DjangoFilterBackend]
    filterset_class = UserCasesMonthlyStatsFilter
    pagination_class = DashboardLimitOffsetPagination


class UserCasesMonthlyStatsDetailView(generics.RetrieveAPIView):
    permission_classes = [IsAdminOrCERT]
    queryset = UserCasesMonthlyStats.objects.select_related("user").all()
    serializer_class = UserCasesMonthlyStatsSerializer


class MonthlyCasesSummaryAggregateView(MonthYearQueryMixin, APIView):
    permission_classes = [IsAuthenticated]

    @extend_schema(
        parameters=[
            MONTH_PARAM,
            YEAR_PARAM,
        ],
        responses=MonthlyCasesSummaryAggregateSerializer,
        description="Aggregate case statistics for a given month and year.",
    )
    def get(self, request):
        month, year = self.get_month_year()

        cache_key = f"dashboard:monthly-cases:{year}:{month}"
        data = cache.get(cache_key)
        if data is None:
            data = MonthlyCasesSummary.objects.filter(
                creation_date__month=month,
                creation_date__year=year,
            ).aggregate(
                suspicious_cases=Coalesce(Sum("suspicious_cases"), 0),
                inconclusive_cases=Coalesce(Sum("inconclusive_cases"), 0),
                failure_cases=Coalesce(Sum("failure_cases"), 0),
                dangerous_cases=Coalesce(Sum("dangerous_cases"), 0),
                safe_cases=Coalesce(Sum("safe_cases"), 0),
                challenged_cases=Coalesce(Sum("challenged_cases"), 0),
                allow_listed_cases=Coalesce(Sum("allow_listed_cases"), 0),
                uncategorized_cases=Coalesce(Sum("uncategorized_cases"), 0),
                spam_cases=Coalesce(Sum("spam_cases"), 0),
                newsletter_cases=Coalesce(Sum("newsletter_cases"), 0),
                classic_phishing_cases=Coalesce(Sum("classic_phishing_cases"), 0),
                clone_cases=Coalesce(Sum("clone_cases"), 0),
                blackmail_cases=Coalesce(Sum("blackmail_cases"), 0),
                whaling_cases=Coalesce(Sum("whaling_cases"), 0),
                internal_cases=Coalesce(Sum("internal_cases"), 0),
                external_cases=Coalesce(Sum("external_cases"), 0),
            )
            cache.set(cache_key, data, DASHBOARD_CACHE_TTL)

        payload = {"month": month, "year": year, **data}
        serializer = MonthlyCasesSummaryAggregateSerializer(instance=payload)
        return Response(serializer.data)


class UserCasesMonthlyStatsAggregateView(MonthYearQueryMixin, APIView):
    # Per-user rows name reporters: Admin/CERT only, like the list/detail views.
    permission_classes = [IsAdminOrCERT]

    @extend_schema(
        parameters=[
            MONTH_PARAM,
            YEAR_PARAM,
        ],
        responses=UserCasesMonthlyStatsAggregateRowSerializer(many=True),
        description="Aggregate per-user case statistics for a given month and year.",
    )
    def get(self, request):
        month, year = self.get_month_year()
        month_str = str(month)
        year_str = str(year)

        cache_key = f"dashboard:user-stats:{year}:{month}"
        cached = cache.get(cache_key)
        if cached is not None:
            serializer = UserCasesMonthlyStatsAggregateRowSerializer(instance=cached, many=True)
            return Response(serializer.data)

        rows = (
            UserCasesMonthlyStats.objects.filter(month=month_str, year=year_str)
            .values("user__username")
            .annotate(
                total_cases=Coalesce(Sum("total_cases"), 0),
                total_safe=Coalesce(Sum("safe_cases"), 0),
                total_dangerous=Coalesce(Sum("dangerous_cases"), 0),
                total_suspicious=Coalesce(Sum("suspicious_cases"), 0),
                total_inconclusive=Coalesce(Sum("inconclusive_cases"), 0),
                total_failure=Coalesce(Sum("failure_cases"), 0),
                total_uncategorized=Coalesce(Sum("uncategorized_cases"), 0),
                total_spam=Coalesce(Sum("spam_cases"), 0),
                total_newsletter=Coalesce(Sum("newsletter_cases"), 0),
                total_classic_phishing=Coalesce(Sum("classic_phishing_cases"), 0),
                total_clone=Coalesce(Sum("clone_cases"), 0),
                total_blackmail=Coalesce(Sum("blackmail_cases"), 0),
                total_whaling=Coalesce(Sum("whaling_cases"), 0),
                total_internal=Coalesce(Sum("internal_cases"), 0),
                total_external=Coalesce(Sum("external_cases"), 0),
                total_challenged=Coalesce(Sum("challenged_cases"), 0),
                total_allow_listed=Coalesce(Sum("allow_listed_cases"), 0),
            )
            .order_by("-total_cases", "user__username")
        )

        payload = [
            {
                "username": row["user__username"],
                "month": month,
                "year": year,
                "total_cases": row["total_cases"],
                "total_safe": row["total_safe"],
                "total_dangerous": row["total_dangerous"],
                "total_suspicious": row["total_suspicious"],
                "total_inconclusive": row["total_inconclusive"],
                "total_failure": row["total_failure"],
                "total_uncategorized": row["total_uncategorized"],
                "total_spam": row["total_spam"],
                "total_newsletter": row["total_newsletter"],
                "total_classic_phishing": row["total_classic_phishing"],
                "total_clone": row["total_clone"],
                "total_blackmail": row["total_blackmail"],
                "total_whaling": row["total_whaling"],
                "total_internal": row["total_internal"],
                "total_external": row["total_external"],
                "total_challenged": row["total_challenged"],
                "total_allow_listed": row["total_allow_listed"],
            }
            for row in rows
        ]

        cache.set(cache_key, payload, DASHBOARD_CACHE_TTL)
        serializer = UserCasesMonthlyStatsAggregateRowSerializer(instance=payload, many=True)
        return Response(serializer.data)
