from dataclasses import dataclass

from django.db.models import Count

from cortex_job.models import CaseAnalyzerJob

NOT_STARTED = "not-started-"  # job id of a file analyzer that could not be started


@dataclass(frozen=True)
class CaseAggregate:
    total: int
    success: int
    failure: int
    deleted: int
    in_progress: int
    waiting: int

    @property
    def pending(self) -> int:
        return self.in_progress + self.waiting

    @property
    def scored(self) -> int:
        """Terminal, non-deleted reports: the denominator for descriptions."""
        return self.total - self.deleted


_STATUS_FIELD = {
    CaseAnalyzerJob.STATUS_SUCCESS: "success",
    CaseAnalyzerJob.STATUS_FAILURE: "failure",
    CaseAnalyzerJob.STATUS_DELETED: "deleted",
    CaseAnalyzerJob.STATUS_INPROGRESS: "in_progress",
    CaseAnalyzerJob.STATUS_WAITING: "waiting",
}


def aggregate_case(case) -> CaseAggregate:
    counts = {v: 0 for v in _STATUS_FIELD.values()}
    total = 0
    rows = (
        CaseAnalyzerJob.objects
        .filter(case=case)
        .values("status")
        .annotate(n=Count("id"))
    )
    for row in rows:
        total += row["n"]
        field = _STATUS_FIELD.get(row["status"])
        if field:
            counts[field] = row["n"]
    return CaseAggregate(total=total, **counts)


def unread_files(case) -> int:
    """How many files of the case no file analyzer read, because none could be started on them."""
    jobs = CaseAnalyzerJob.objects.filter(case=case, analyzer_report__file__isnull=False)
    unread = set(jobs.filter(cortex_job_id__startswith=NOT_STARTED).values_list("analyzer_report__file_id", flat=True))
    if unread:
        unread -= set(jobs.filter(status=CaseAnalyzerJob.STATUS_SUCCESS).values_list("analyzer_report__file_id", flat=True))
    return len(unread)
