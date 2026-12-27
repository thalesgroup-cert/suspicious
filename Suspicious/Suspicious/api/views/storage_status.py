"""/api/settings/storage/: the object storage in use, a test of its buckets, and for superusers its setup."""
import logging

from rest_framework import status
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from api.permissions.feeder import CanManageFeeder
from api.views.sign_in import IsSuperUser
from settings import storage_setup, storage_status

logger = logging.getLogger(__name__)

# some bucket names are read with the storage keys
UNREADABLE = {"error": "The storage settings could not be read. Check the secret store."}


def _answer(make) -> Response:
    try:
        return Response(make())
    except RuntimeError:
        return Response(UNREADABLE, status=status.HTTP_503_SERVICE_UNAVAILABLE)


def _shown(user):
    def make():
        shown = storage_status.describe()
        if user.is_superuser:  # whoever chooses the store can read and replace what is in it
            shown["form"] = storage_setup.current()
        return shown
    return make


def _refused(body: dict, code: int = status.HTTP_400_BAD_REQUEST) -> Response:
    return Response(body, status=code)


class StorageView(APIView):
    """GET / PUT /api/settings/storage/"""

    permission_classes = [IsAuthenticated, CanManageFeeder]  # the same people as the mail server settings

    def get_permissions(self):
        if self.request.method == "PUT":
            return [IsAuthenticated(), IsSuperUser()]
        return super().get_permissions()

    def get(self, request):
        return _answer(_shown(request.user))

    def put(self, request):
        try:
            storage_setup.save(request.data, request.user)
        except storage_setup.NeedsConfirmation as exc:
            return _refused({"confirm": str(exc)}, status.HTTP_409_CONFLICT)
        except storage_setup.TestFailed as exc:
            return _refused({"error": str(exc), "buckets": exc.rows})
        except ValueError as exc:
            return _refused({"error": str(exc)})
        except Exception as exc:  # noqa: BLE001  # a secret store error
            logger.error("storage settings were not saved (%s)", type(exc).__name__)
            return _refused({"error": "The secret store could not be read or written. The settings were not saved."},
                            status.HTTP_503_SERVICE_UNAVAILABLE)
        return _answer(_shown(request.user))


class StorageTestView(APIView):
    """POST /api/settings/storage/test/"""

    permission_classes = [IsAuthenticated, CanManageFeeder]

    def post(self, request):
        return _answer(storage_status.check)
