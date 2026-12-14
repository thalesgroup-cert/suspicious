"""An analyst asks the configured model one question about one case. Neither the question nor the answer is logged, and
an error body never carries what the transport said (it can name the model server or hold a key)."""
from __future__ import annotations

import logging

from django.core.cache import cache
from drf_spectacular.utils import OpenApiResponse, extend_schema
from rest_framework import serializers
from rest_framework.exceptions import NotFound
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.throttling import ScopedRateThrottle
from rest_framework.views import APIView

from api.audit import log_case_question
from api.permissions.submissions import has_elevated_view
from api.views.downloads import get_request_ip
from api.views.investigations import InvestigationAccessMixin, IsInvestigator
from connectors.contrib.case_assistant.connector import TIMEOUT_SECONDS, answer
from connectors.contrib.case_assistant.context import build_case_prompt
from connectors.delivery import get_state
from connectors.registry import registry

logger = logging.getLogger(__name__)


class CaseQuestionSerializer(serializers.Serializer):
    question = serializers.CharField(max_length=1000)


class CaseAnswerSerializer(serializers.Serializer):
    answer = serializers.CharField()
    provider = serializers.CharField()
    model = serializers.CharField(allow_blank=True)


@extend_schema(
    request=CaseQuestionSerializer,
    responses={
        200: CaseAnswerSerializer,
        400: OpenApiResponse(description="The question is blank or longer than 1000 characters."),
        404: OpenApiResponse(description="Investigation not found."),
        409: OpenApiResponse(description="The case_assistant connector is disabled."),
        429: OpenApiResponse(description="More than 10 questions in a minute, or one is still pending."),
        502: OpenApiResponse(description="The model could not answer."),
    },
)
class CaseQuestionView(InvestigationAccessMixin, APIView):
    permission_classes = [IsAuthenticated, IsInvestigator]
    throttle_classes = [ScopedRateThrottle]
    throttle_scope = "case_assistant"

    def post(self, request, case_id: int):
        case = self.get_case_or_404(case_id)
        # A CISO on their own submission is its reporter, not its analyst.
        if not has_elevated_view(request.user, case):
            raise NotFound("Investigation not found.")
        body = CaseQuestionSerializer(data=request.data)
        if not body.is_valid():
            return Response({"detail": "The question must be 1 to 1000 characters."}, status=400)
        if not get_state("case_assistant").enabled:
            return Response({"detail": "The case assistant is not enabled."}, status=409)

        def audit(outcome):
            log_case_question(user=request.user, case_id=case.id, outcome=outcome, ip=get_request_ip(request))

        try:
            config = registry.instantiate("case_assistant").config
            prompt = build_case_prompt(case, body.validated_data["question"])
            # One pending question per user: a call can hold a sync gunicorn worker for TIMEOUT_SECONDS.
            pending = f"case_assistant:pending:{request.user.pk}"
            if not cache.add(pending, 1, TIMEOUT_SECONDS + 10):  # expires if the worker is killed
                return Response({"detail": "Your previous question is still being answered."}, status=429)
            try:
                text, provider, model = answer(config, prompt)
            finally:
                cache.delete(pending)
        except Exception as exc:  # the type only: the message can hold the server's address or a key
            logger.warning("case question on case %s failed: %s", case.id, type(exc).__name__)
            audit("failed")
            return Response({"detail": "The model could not answer."}, status=502)
        audit("answered")
        return Response({"answer": text, "provider": provider, "model": model})
