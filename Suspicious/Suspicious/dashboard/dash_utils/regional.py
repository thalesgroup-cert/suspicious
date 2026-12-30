"""Live dashboard summary over Case, optionally restricted to reporters in
every group of ``group_names`` (country / region / GBU, AND semantics as in
profiles.profiles_utils.scope).

A report counts in the month its case was created, in the server timezone:
the same bucket as the Investigation list's from/to date filter.
"""
import math
import statistics
from collections import defaultdict
from datetime import datetime, timedelta

from django.conf import settings
from django.contrib.auth.models import User
from django.db.models import Count, Q
from django.db.models.functions import TruncWeek
from django.utils import timezone

from case_handler.models import Case, CampaignMember, CaseRecheck, CaseVerdict, Result, Status
from profiles.profiles_utils.scope import restrict_to_groups

FINISHED = (Status.DONE, Status.CHALLENGED)  # a verdict exists
RUNNING = (Status.TODO, Status.ONGOING)
OUTCOMES = {
    "safe": Result.SAFE,
    "inconclusive": Result.INCONCLUSIVE,
    "suspicious": Result.SUSPICIOUS,
    "dangerous": Result.DANGEROUS,
    "failure": Result.FAILURE,
}
_NO_FILE_OR_MAIL = Q(fileOrMail__file_id__isnull=True, fileOrMail__mail_id__isnull=True)
_NO_SINGLE_IOC = Q(
    nonFileIocs__url_id__isnull=True,
    nonFileIocs__ip_id__isnull=True,
    nonFileIocs__hash_id__isnull=True,
)
# Same precedence as api.serializers.investigations.get_case_type.
BY_TYPE = {
    "MAIL": Q(fileOrMail__file_id__isnull=True, fileOrMail__mail_id__isnull=False),
    "FILE": Q(fileOrMail__file_id__isnull=False),
    "URL": _NO_FILE_OR_MAIL & Q(nonFileIocs__url_id__isnull=False),
    "IP": _NO_FILE_OR_MAIL & Q(nonFileIocs__url_id__isnull=True, nonFileIocs__ip_id__isnull=False),
    "HASH": _NO_FILE_OR_MAIL
    & Q(nonFileIocs__url_id__isnull=True, nonFileIocs__ip_id__isnull=True, nonFileIocs__hash_id__isnull=False),
    "IOC": _NO_FILE_OR_MAIL & _NO_SINGLE_IOC & Q(observable_group_id__isnull=False),
    "UNKNOWN": _NO_FILE_OR_MAIL & _NO_SINGLE_IOC & Q(observable_group_id__isnull=True),
}
TOP_REPORTERS_LIMIT = 10


def month_bounds(month: int, year: int):
    """[start, end) of the month in the server timezone."""
    tz = timezone.get_current_timezone()
    start = timezone.make_aware(datetime(year, month, 1), tz)
    end = timezone.make_aware(datetime(year + month // 12, month % 12 + 1, 1), tz)
    return start, end


def month_cases(month, year):
    """Cases created in that month."""
    start, end = month_bounds(month, year)
    return Case.objects.filter(creation_date__gte=start, creation_date__lt=end)


def _cases(month, year, group_names):
    qs = month_cases(month, year)
    if group_names is None:
        return qs
    # pk__in subquery: the group joins never fan out the aggregates below.
    return Case.objects.filter(pk__in=restrict_to_groups(qs, group_names).values("pk"))


def _counts(cases) -> dict:
    agg = cases.aggregate(
        reports=Count("pk"),
        in_progress=Count("pk", filter=Q(status__in=RUNNING)),
        reporters=Count("reporter", distinct=True, filter=_not_service_account()),
        **{f"o_{k}": Count("pk", filter=Q(status__in=FINISHED, results=v)) for k, v in OUTCOMES.items()},
        **{f"t_{k}": Count("pk", filter=q) for k, q in BY_TYPE.items()},
        exercises=Count("pk", filter=Q(is_exercise=True)),
    )
    return {
        "reports": agg["reports"],
        "outcomes": {k: agg[f"o_{k}"] for k in OUTCOMES},
        "in_progress": agg["in_progress"],
        "by_type": {k: agg[f"t_{k}"] for k in BY_TYPE},
        "reporters": agg["reporters"],
        # Phishing exercises, already counted in "reports": the KPI "of which exercises".
        "exercises": agg["exercises"],
    }


MAX_DWELL = timedelta(days=30)  # a mail "Date" further back than this is a forwarded old mail or a wrong clock


def _spread(seconds: list[float]) -> dict:
    """Median and 90th percentile, in whole seconds; None when there is nothing to measure."""
    if not seconds:
        return {"median": None, "p90": None, "n": 0}
    ordered = sorted(seconds)
    return {
        "median": round(statistics.median(ordered)),
        "p90": round(ordered[max(0, math.ceil(0.9 * len(ordered)) - 1)]),
        "n": len(ordered),
    }


def _kpis(cases) -> dict:
    """How fast and how hands-free triage was for the cases of a month.

    - time_to_verdict: created to first finalised, finished cases whose analysis did not fail.
    - time_to_report: the mail's own Date header to the case creation (mail cases only; 0 to 30 days; the header is the
      sender's clock, so read it as an indication).
    - handled_without_analyst: finished, not challenged, no analyst ever saved a verdict on it (``last_update_by`` empty).
    - challenged: finished cases the reporter challenged.
    - campaigns: campaigns that have a case of the month, and how many of the month's cases they hold.
    """
    finished = cases.filter(status__in=FINISHED)
    verdict = [
        (done - created).total_seconds()
        for created, done in finished.exclude(results=Result.FAILURE).filter(finalized_at__isnull=False)
        .values_list("creation_date", "finalized_at")
    ]
    report = [
        (created - sent).total_seconds()
        for created, sent in cases.filter(fileOrMail__mail__date__isnull=False).values_list("creation_date", "fileOrMail__mail__date")
        if timedelta(0) <= created - sent <= MAX_DWELL
    ]
    agg = finished.aggregate(
        total=Count("pk"),
        touched=Count("pk", filter=Q(last_update_by__isnull=False)),
        challenged=Count("pk", filter=Q(is_challenged=True)),
        untouched=Count("pk", filter=Q(last_update_by__isnull=True, is_challenged=False)),
    )
    sizes = list(
        CampaignMember.objects.filter(case__in=cases.values("pk")).values("campaign_id").annotate(n=Count("pk")).values_list("n", flat=True)
    )
    return {
        "time_to_verdict": _spread(verdict),
        "time_to_report": _spread(report),
        "finished": agg["total"],
        "handled_without_analyst": agg["untouched"],
        "challenged": agg["challenged"],
        "campaigns": {"count": len(sizes), "largest": max(sizes, default=0), "cases": sum(sizes)},
    }


REASSESSED_LIST_LIMIT = 10


def _reassessment(cases) -> dict:
    """What the re-analysis of finalised cases (living verdict) found for the cases of a month.

    - rechecked: cases with at least one finished re-analysis.
    - would_change: of those, cases where it found a different verdict (in log mode nothing is applied).
    - escalated: cases whose verdict was raised and applied (enforce mode), newest first in ``recent``.
    """
    rechecks = CaseRecheck.objects.filter(case__in=cases.values("pk"), state=CaseRecheck.State.DONE)
    applied = (
        CaseVerdict.objects.filter(case__in=cases.values("pk"), reason=CaseVerdict.Reason.RECHECK)
        .order_by("-at", "-pk")
    )
    recent = [
        {"case_id": v.case_id, "at": v.at.isoformat(), "previous": (v.sources or {}).get("previous", ""),
         "now": v.results}
        for v in applied[:REASSESSED_LIST_LIMIT]
    ]
    return {
        "rechecked": rechecks.values("case_id").distinct().count(),
        "would_change": rechecks.filter(outcome__changed=True).values("case_id").distinct().count(),
        "escalated": applied.values("case_id").distinct().count(),
        "recent": recent,
    }


def _trend(cases, month, year) -> list[dict]:
    """Reports per ISO week (Monday start) touching the month, up to today; [] when empty."""
    per_week = {
        row["week"].date(): row["n"]
        for row in cases.annotate(week=TruncWeek("creation_date")).values("week").annotate(n=Count("pk"))
        # NULL when MariaDB lacks time-zone tables: those rows cannot be placed in a week.
        if row["week"] is not None
    }
    if not per_week:
        return []
    start, end = month_bounds(month, year)
    first = start.date() - timedelta(days=start.weekday())
    # Stop at today (server timezone, like month_bounds): weeks that have not
    # started are not zero-report weeks. Past months are unaffected.
    last = min((end - timedelta(days=1)).date(), timezone.localdate())
    weeks = []
    while first <= last:
        weeks.append({"week_start": first.isoformat(), "reports": per_week.get(first, 0)})
        first += timedelta(days=7)
    return weeks


def _not_service_account() -> Q:
    """The SUSPICIOUS_EMAIL mailbox submits on behalf of others: never a reporter."""
    service = getattr(settings, "SUSPICIOUS_EMAIL", None)
    return ~Q(reporter__username=service) if service else Q()


def _top_reporters(cases) -> list[dict]:
    """One entry per user, labelled by email local part; the full username only where local parts collide."""
    rows = (
        cases.filter(_not_service_account(), reporter__isnull=False)
        .values_list("reporter_id", "reporter__username")
        .annotate(n=Count("pk"))
        .order_by("-n", "reporter__username")
    )
    rows = [(username.strip(), n) for _, username, n in rows if username and username.strip()]
    local = [u.partition("@")[0] or u for u, _ in rows]
    taken = defaultdict(int)
    for name in local:
        taken[name] += 1
    labelled = [(name if taken[name] == 1 else u, n) for (u, n), name in zip(rows, local)]
    ranked = sorted(labelled, key=lambda item: (-item[1], item[0]))[:TOP_REPORTERS_LIMIT]
    return [{"label": label, "value": value} for label, value in ranked]


def _new_users(month, year, group_names) -> int:
    start, end = month_bounds(month, year)
    users = User.objects.filter(date_joined__gte=start, date_joined__lt=end)
    if group_names is not None:
        users = restrict_to_groups(users, group_names, lookup="groups__name")
    return users.count()


def summarise(month: int, year: int, group_names: list[str] | None, include_names: bool = False) -> dict:
    """Live summary for one month. ``group_names`` None means Overall."""
    cases = _cases(month, year, group_names)
    summary = _counts(cases)
    prev_month, prev_year = (12, year - 1) if month == 1 else (month - 1, year)
    prev_cases = _cases(prev_month, prev_year, group_names)
    previous = _counts(prev_cases)
    summary.update(
        new_users=_new_users(month, year, group_names),
        triage=_kpis(cases),
        reassessment=_reassessment(cases),
        previous={"reports": previous["reports"], "outcomes": previous["outcomes"], "triage": _kpis(prev_cases)},
        trend=_trend(cases, month, year),
        top_reporters=_top_reporters(cases) if include_names else None,
    )
    return summary
