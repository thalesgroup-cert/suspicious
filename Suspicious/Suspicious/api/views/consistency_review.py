"""The review list of the mail_consistency connector: the facts it recorded in the last weeks, newest first, and an Admin or
CERT verdict on each case (false alarm, or confirmed). The share of false alarms is what the log-mode review is for."""
from datetime import timedelta

from django.db.models import Count
from django.utils import timezone
from rest_framework import status
from rest_framework.response import Response
from rest_framework.views import APIView

from api.permissions.settings import IsAdminOrCERT
from case_handler.models import Case
from connectors.engines import MAIL_CONSISTENCY_ANALYZER
from connectors.models import ConsistencyReview
from cortex_job.models import CaseAnalyzerJob

DEFAULT_DAYS, MAX_DAYS = 28, 90
MAX_ROWS = 200  # newest cases listed; the counts cover the whole window


def _days(raw) -> int | None:
    if raw is None:
        return DEFAULT_DAYS
    return int(raw) if raw.isascii() and raw.isdigit() and 1 <= int(raw) <= MAX_DAYS else None


def _recorded(job):
    """(facts, points) of a job's report; an unexpected report body gives no facts, never an error."""
    try:
        result = job.analyzer_report.report_full["results"][0]
        facts = [{"key": str(f.get("key", "")), "points": int(f.get("points", 0)), "reason": str(f.get("reason", ""))} for f in result.get("facts", [])]
        return facts, sum(f["points"] for f in facts)
    except (KeyError, IndexError, TypeError, ValueError, AttributeError):
        return [], 0


def _review(case):
    review = getattr(case, "consistency_review", None)
    if review is None:
        return None
    return {"verdict": review.verdict, "reviewer": review.reviewer.username if review.reviewer else None, "reviewed_at": review.reviewed_at}


def _jobs():
    return CaseAnalyzerJob.objects.filter(analyzer__name=MAIL_CONSISTENCY_ANALYZER, analyzer_report__isnull=False)


class ConsistencyReviewListView(APIView):
    """GET /api/settings/consistency-review/?days=28 (Admin and CERT)."""

    permission_classes = [IsAdminOrCERT]

    def get(self, request):
        days = _days(request.query_params.get("days"))
        if days is None:
            return Response({"days": f"A whole number of days from 1 to {MAX_DAYS}."}, status=status.HTTP_400_BAD_REQUEST)
        window = _jobs().filter(created_at__gte=timezone.now() - timedelta(days=days))
        case_ids = set(window.values_list("case_id", flat=True))
        verdicts = dict(ConsistencyReview.objects.filter(case_id__in=case_ids).values_list("verdict").annotate(n=Count("pk")))
        total = len(case_ids)
        counts = {"total": total, "false_alarm": verdicts.get(ConsistencyReview.FALSE_ALARM, 0), "confirmed": verdicts.get(ConsistencyReview.CONFIRMED, 0)}
        counts["unreviewed"] = total - counts["false_alarm"] - counts["confirmed"]

        rows, seen = [], set()
        jobs = window.select_related("analyzer_report", "case__fileOrMail__mail", "case__consistency_review__reviewer").order_by("-created_at", "-pk")
        for job in jobs.iterator(chunk_size=200):
            if job.case_id in seen:
                continue
            seen.add(job.case_id)
            if len(rows) == MAX_ROWS:
                break
            mail = getattr(job.case.fileOrMail, "mail", None) if job.case.fileOrMail_id else None
            facts, points = _recorded(job)
            rows.append({"case_id": job.case_id, "created": job.created_at, "subject": mail.subject if mail else "", "sender": mail.mail_from if mail else "",
                         "points": points, "facts": facts, "review": _review(job.case)})
        return Response({"days": days, "counts": counts, "truncated": total > len(rows), "results": rows})


class ConsistencyReviewMarkView(APIView):
    """PUT /api/settings/consistency-review/<case_id>/ with {"verdict": "false_alarm" | "confirmed" | null} (Admin and CERT)."""

    permission_classes = [IsAdminOrCERT]

    def put(self, request, case_id: int):
        allowed = {ConsistencyReview.FALSE_ALARM, ConsistencyReview.CONFIRMED}
        if not isinstance(request.data, dict) or "verdict" not in request.data:
            return Response({"verdict": "Required: false_alarm, confirmed or null."}, status=status.HTTP_400_BAD_REQUEST)
        verdict = request.data["verdict"]
        if verdict is not None and verdict not in allowed:
            return Response({"verdict": "One of false_alarm, confirmed, or null to clear."}, status=status.HTTP_400_BAD_REQUEST)
        if not Case.objects.filter(pk=case_id).exists() or not _jobs().filter(case_id=case_id).exists():
            return Response({"detail": "No consistency facts recorded for this case."}, status=status.HTTP_404_NOT_FOUND)
        if verdict is None:
            ConsistencyReview.objects.filter(case_id=case_id).delete()
            return Response({"case_id": case_id, "review": None})
        review, _ = ConsistencyReview.objects.update_or_create(case_id=case_id, defaults={"verdict": verdict, "reviewer": request.user})
        return Response({"case_id": case_id, "review": {"verdict": review.verdict, "reviewer": request.user.username, "reviewed_at": review.reviewed_at}})
