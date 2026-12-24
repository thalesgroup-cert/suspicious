"""Operator views: how the analyzers are doing, from the CaseAnalyzerJob ledger. Read-only."""
from datetime import timedelta

from django.db.models import Count, Max, Min, Q
from django.utils import timezone
from drf_spectacular.utils import extend_schema
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from api.permissions.settings import IsAdminOrCERT
from cortex_job.models import Analyzer, CaseAnalyzerJob

FAILURE_LIST_SIZE = 25


class OperationsAnalyzersView(APIView):
    permission_classes = [IsAuthenticated, IsAdminOrCERT]

    @extend_schema(summary="Analyzer health: job counts per analyzer and the latest failures")
    def get(self, request):
        now = timezone.now()
        day, week = now - timedelta(hours=24), now - timedelta(days=7)
        failed = Q(status=CaseAnalyzerJob.STATUS_FAILURE)
        jobs = CaseAnalyzerJob.objects

        windows = {
            r["analyzer_id"]: r
            for r in jobs.filter(created_at__gte=week).values("analyzer_id").annotate(
                jobs_7d=Count("id"), failed_7d=Count("id", filter=failed),
                jobs_24h=Count("id", filter=Q(created_at__gte=day)),
                failed_24h=Count("id", filter=failed & Q(created_at__gte=day)),
            )
        }
        pending = {
            r["analyzer_id"]: r
            for r in jobs.filter(status__in=CaseAnalyzerJob.PENDING_STATUSES).values("analyzer_id").annotate(
                n=Count("id"), oldest=Min("created_at"))
        }
        last = {
            status: dict(jobs.filter(status=status).values_list("analyzer_id").annotate(Max("created_at")))
            for status in (CaseAnalyzerJob.STATUS_SUCCESS, CaseAnalyzerJob.STATUS_FAILURE)
        }

        analyzers = []
        for a in Analyzer.objects.order_by("name"):
            w, p = windows.get(a.pk, {}), pending.get(a.pk, {})
            analyzers.append({
                "id": a.pk, "name": a.name, "source": a.source, "is_active": a.is_active,
                "jobs_24h": w.get("jobs_24h", 0), "failed_24h": w.get("failed_24h", 0),
                "jobs_7d": w.get("jobs_7d", 0), "failed_7d": w.get("failed_7d", 0),
                "pending": p.get("n", 0), "oldest_pending_at": p.get("oldest"),
                "last_success_at": last[CaseAnalyzerJob.STATUS_SUCCESS].get(a.pk),
                "last_failure_at": last[CaseAnalyzerJob.STATUS_FAILURE].get(a.pk),
            })

        failures = [
            {"case_id": j.case_id, "analyzer": j.analyzer.name, "status": j.status,
             "created_at": j.created_at, "completed_at": j.completed_at}
            for j in jobs.filter(failed, created_at__gte=week).select_related("analyzer")
            .order_by("-completed_at", "-pk")[:FAILURE_LIST_SIZE]
        ]
        return Response({"generated_at": now, "analyzers": analyzers, "failures": failures})
