"""One recorded campaign and its mails, for the live campaign page."""
from django.shortcuts import get_object_or_404
from drf_spectacular.utils import OpenApiResponse, extend_schema
from rest_framework.response import Response
from rest_framework.views import APIView

from api.permissions.dashboard import StatsReadPermission
from api.serializers.submissions import resolve_case_artifact
from case_handler.models import Campaign, Case, Result, Status
from connectors.registry import registry
from profiles.profiles_utils.scope import scoped_case_queryset

MAX_MEMBER_ROWS = 500
_FINISHED = (Status.DONE, Status.CHALLENGED)


def _thehive_url(campaign):
    alert_id = campaign.external_refs.get("thehive")
    url = registry.instantiate("thehive").config.get("url") if alert_id else None
    return f"{url.rstrip('/')}/alerts/{alert_id}/details" if url else None


class CampaignDetailView(APIView):
    permission_classes = [StatsReadPermission]

    @extend_schema(
        tags=["Campaigns"],
        operation_id="campaign_detail",
        summary="Get one recorded campaign and its mails",
        description=(
            "Counts cover the whole campaign. Member rows are limited to the caller's scope "
            f"(`outside_scope` says how many are left out) and to the {MAX_MEMBER_ROWS} most recent. "
            "`verdict` is null until the case is finished."
        ),
        responses={200: OpenApiResponse(description="Campaign header and member rows."),
                   404: OpenApiResponse(description="No campaign with this reference.")},
    )
    def get(self, request, ref: str):
        campaign = get_object_or_404(Campaign, ref=ref)
        members = campaign.members.order_by("-joined_at", "-id")
        total = members.count()
        visible = scoped_case_queryset(Case.objects.all(), request.user)
        in_scope = members.filter(case__in=visible.values("pk"))
        rows = in_scope.select_related(
            "case__fileOrMail__mail", "case__fileOrMail__file", "case__nonFileIocs__url",
            "case__nonFileIocs__ip", "case__nonFileIocs__hash",
        )[:MAX_MEMBER_ROWS]
        oldest, newest = members.last(), members.first()
        return Response({
            "ref": campaign.ref,
            "title": campaign.title,
            "members_total": total,
            "dangerous": members.filter(case__results=Result.DANGEROUS, case__status__in=_FINISHED).count(),
            "first_joined": oldest.joined_at if oldest else None,
            "last_joined": newest.joined_at if newest else None,
            "thehive_url": _thehive_url(campaign),
            "outside_scope": total - in_scope.count(),
            "members": [
                {
                    "case_id": m.case_id,
                    "joined_at": m.joined_at,
                    "subject": resolve_case_artifact(m.case),
                    "verdict": m.case.results if m.case.status in _FINISHED else None,
                    "status": m.case.status,
                }
                for m in rows
            ],
        })
