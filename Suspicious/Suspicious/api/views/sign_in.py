"""LDAP and OIDC sign-in settings. Superusers only: whoever chooses the server can sign in as any account."""
import logging

from rest_framework import status
from rest_framework.permissions import BasePermission, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from api.views.oidc import _redirect_uri
from settings import sign_in

logger = logging.getLogger(__name__)


class IsSuperUser(BasePermission):
    message = "Superusers only."

    def has_permission(self, request, view) -> bool:
        return bool(request.user and request.user.is_active and request.user.is_superuser)


def _state(request) -> Response:
    state = sign_in.current()
    return Response({**state, "redirect_uri": _redirect_uri(request, state["oidc"])})


def _unreadable(exc: Exception) -> Response:
    logger.error("sign-in settings could not be read (%s)", type(exc).__name__)
    return Response({"error": "The settings or their secrets could not be read. Check the secret store."},
                    status=status.HTTP_503_SERVICE_UNAVAILABLE)


class SignInView(APIView):
    """GET / PUT /api/settings/sign-in/"""

    permission_classes = [IsAuthenticated, IsSuperUser]

    def get(self, request):
        try:
            return _state(request)
        except Exception as exc:  # noqa: BLE001
            return _unreadable(exc)

    def put(self, request):
        try:
            sign_in.save(request.data, request.user)
        except ValueError as exc:
            return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
        except Exception as exc:  # noqa: BLE001  # a secret store error
            logger.error("sign-in settings were not saved (%s)", type(exc).__name__)
            return Response({"error": "The secret store could not be written. Nothing was saved."},
                            status=status.HTTP_503_SERVICE_UNAVAILABLE)
        return _state(request)


class SignInTestView(APIView):
    """POST /api/settings/sign-in/test/<ldap|oidc>/"""

    permission_classes = [IsAuthenticated, IsSuperUser]

    def post(self, request, kind: str):
        if kind not in sign_in.KINDS:
            return Response(status=status.HTTP_404_NOT_FOUND)
        try:
            return Response(sign_in.check(kind, request.data, _redirect_uri(request, {})))
        except ValueError as exc:
            return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
        except Exception as exc:  # noqa: BLE001  # the tests catch their own; this is the settings or secrets
            return _unreadable(exc)
