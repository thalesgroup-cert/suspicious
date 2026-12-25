"""Operator views: how the analyzers are doing, from the CaseAnalyzerJob ledger. Read-only."""
from datetime import timedelta

from django.db.models import Count, F, Max, Min, Q
from django.utils import timezone
from drf_spectacular.utils import extend_schema
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from api.permissions.settings import IsAdminOrCERT
from connectors.engines import stale_timeout
from cortex_job.models import Analyzer, AnalyzerReport, CaseAnalyzerJob

FAILURE_LIST_SIZE = 25


class OperationsAnalyzersView(APIView):
    permission_classes = [IsAuthenticated, IsAdminOrCERT]

    @extend_schema(summary="Analyzer health: job counts per analyzer and the latest failures")
    def get(self, request):
        now = timezone.now()
        day, week = now - timedelta(hours=24), now - timedelta(days=7)
        failed = Q(status=CaseAnalyzerJob.STATUS_FAILURE)
        jobs = CaseAnalyzerJob.objects
        # A failure marked no sooner than the engine's stale timeout after the start is fail_stale_jobs giving up,
        # not the analyzer reporting an error (the ledger stores no reason).
        gave_up = Q(pk__in=[])
        for source in Analyzer.objects.values_list("source", flat=True).distinct():
            limit = timedelta(seconds=stale_timeout(source))
            gave_up |= Q(analyzer__source=source, completed_at__gte=F("created_at") + limit)
        timed_out = failed & gave_up

        # Finished jobs only: pending ones are in their own column, Deleted ones say nothing about the analyzer.
        # A reused result is another case's row on the same job id, so count job ids, not rows.
        finished = (CaseAnalyzerJob.STATUS_SUCCESS, CaseAnalyzerJob.STATUS_FAILURE)
        windows = {
            r["analyzer_id"]: r
            for r in jobs.filter(status__in=finished, created_at__gte=week).values("analyzer_id").annotate(
                jobs_7d=Count("cortex_job_id", distinct=True),
                failed_7d=Count("cortex_job_id", distinct=True, filter=failed),
                jobs_24h=Count("cortex_job_id", distinct=True, filter=Q(created_at__gte=day)),
                failed_24h=Count("cortex_job_id", distinct=True, filter=failed & Q(created_at__gte=day)),
                timed_out_7d=Count("cortex_job_id", distinct=True, filter=timed_out),
                timed_out_24h=Count("cortex_job_id", distinct=True, filter=timed_out & Q(created_at__gte=day)),
            )
        }
        pending = {
            r["analyzer_id"]: r
            for r in jobs.filter(status__in=CaseAnalyzerJob.PENDING_STATUSES).values("analyzer_id").annotate(
                n=Count("id"), oldest=Min("created_at"))
        }
        # Last success is when a report was made: a reused result adds a ledger row but ran nothing.
        # The mail AI is deferred and makes no report, so there its ledger row says when. Not "report is null":
        # retention purges old reports of every analyzer.
        last_success = dict(
            AnalyzerReport.objects.filter(status="Success").values_list("analyzer_id").annotate(Max("creation_date")))
        for analyzer_id, when in (
            jobs.filter(analyzer__source="ai_model", status=CaseAnalyzerJob.STATUS_SUCCESS)
            .values_list("analyzer_id").annotate(Max("created_at"))
        ):
            last_success[analyzer_id] = max(when, last_success.get(analyzer_id, when))
        last_failure = dict(jobs.filter(failed).values_list("analyzer_id").annotate(Max("created_at")))

        analyzers = []
        for a in Analyzer.objects.order_by("name"):
            w, p = windows.get(a.pk, {}), pending.get(a.pk, {})
            analyzers.append({
                "id": a.pk, "name": a.name, "source": a.source, "is_active": a.is_active,
                "jobs_24h": w.get("jobs_24h", 0), "failed_24h": w.get("failed_24h", 0),
                "jobs_7d": w.get("jobs_7d", 0), "failed_7d": w.get("failed_7d", 0),
                "timed_out_24h": w.get("timed_out_24h", 0), "timed_out_7d": w.get("timed_out_7d", 0),
                "pending": p.get("n", 0), "oldest_pending_at": p.get("oldest"),
                "last_success_at": last_success.get(a.pk),
                "last_failure_at": last_failure.get(a.pk),
            })

        recent = list(
            jobs.filter(failed, created_at__gte=week).select_related("analyzer")
            .order_by(F("completed_at").desc(nulls_last=True), "-pk")[:FAILURE_LIST_SIZE]
        )
        given_up = set(jobs.filter(gave_up, pk__in=[j.pk for j in recent]).values_list("pk", flat=True))
        failures = [
            {"case_id": j.case_id, "analyzer": j.analyzer.name, "status": j.status, "timed_out": j.pk in given_up,
             "created_at": j.created_at, "completed_at": j.completed_at}
            for j in recent
        ]
        return Response({"generated_at": now, "analyzers": analyzers, "failures": failures})
