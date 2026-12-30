"""/api/settings/outgoing-mail/: the mail server, sender, texts and links. The password never comes back."""
from __future__ import annotations

import logging

from rest_framework import status
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from api.permissions.feeder import CanManageFeeder
from api.views.mailboxes import STORE_DOWN
from settings import outgoing_mail

logger = logging.getLogger("api.outgoing_mail")


def _shown() -> dict:
    values = outgoing_mail.current()
    values["smtp"]["has_password"] = bool(outgoing_mail.stored_password())
    return values


def _refused(message: str) -> Response:
    return Response({"error": message}, status=status.HTTP_400_BAD_REQUEST)


class OutgoingMailView(APIView):
    """GET, PUT /api/settings/outgoing-mail/"""

    permission_classes = [IsAuthenticated, CanManageFeeder]  # the same people: who may hold mail credentials

    def get(self, request):
        try:
            return Response(_shown())
        except RuntimeError:
            return Response(STORE_DOWN, status=status.HTTP_503_SERVICE_UNAVAILABLE)

    def put(self, request):
        try:
            outgoing_mail.save(request.data, request.user)
            return Response(_shown())
        except ValueError as exc:
            return _refused(str(exc))
        except Exception as exc:  # noqa: BLE001  # no store, or Vault refusing or down
            logger.warning("outgoing mail not saved: %s", type(exc).__name__)
            return Response(STORE_DOWN, status=status.HTTP_503_SERVICE_UNAVAILABLE)


class OutgoingMailTestView(APIView):
    """POST /api/settings/outgoing-mail/test/: one mail to the caller, with the form's values."""

    permission_classes = [IsAuthenticated, CanManageFeeder]

    def post(self, request):
        if not request.user.email:
            return _refused("Your account has no e-mail address to send the test to.")
        try:
            return Response(outgoing_mail.send_test(request.data, request.user.email))
        except ValueError as exc:
            return _refused(str(exc))
        except RuntimeError:
            return Response(STORE_DOWN, status=status.HTTP_503_SERVICE_UNAVAILABLE)
