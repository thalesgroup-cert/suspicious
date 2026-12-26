"""What the extractor found in a case's mail, and the analyst's answer to "is this real?"."""
from drf_spectacular.utils import extend_schema
from rest_framework import serializers
from rest_framework.exceptions import NotFound
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from api.views.investigations import InvestigationAccessMixin, IsCaseEditor, IsInvestigator
from ioc_extract import store


class ReviewSerializer(serializers.Serializer):
    real = serializers.BooleanField(allow_null=True)


class _FindingsView(InvestigationAccessMixin, APIView):
    def mail_of(self, case_id: int):
        link = self.get_case_or_404(case_id).fileOrMail
        return link.mail if link else None


@extend_schema(tags=["Investigations"])
class FindingsView(_FindingsView):
    permission_classes = [IsAuthenticated, IsInvestigator]

    def get(self, request, case_id: int):
        mail = self.mail_of(case_id)
        return Response({"findings": store.rows(mail) if mail else []})


@extend_schema(tags=["Investigations"], request=ReviewSerializer)
class FindingReviewView(_FindingsView):
    permission_classes = [IsAuthenticated, IsCaseEditor]

    def put(self, request, case_id: int, finding_id: int):
        mail = self.mail_of(case_id)
        body = ReviewSerializer(data=request.data)
        body.is_valid(raise_exception=True)
        if "real" not in request.data:  # in form data a missing boolean reads as null, which clears the mark
            raise serializers.ValidationError({"real": ["This field is required."]})
        real = body.validated_data["real"]
        if mail is None or not store.review(mail, finding_id, real, request.user):
            raise NotFound("Finding not found.")
        return Response({"id": finding_id, "real": real})
