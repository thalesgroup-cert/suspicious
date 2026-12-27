"""/api/settings/storage/: the object storage in use and a test of its buckets. Nothing is saved."""
from rest_framework import status
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from api.permissions.feeder import CanManageFeeder
from settings import storage_status

# some bucket names are read with the storage keys
UNREADABLE = {"error": "The storage settings could not be read. Check the secret store."}


def _answer(make) -> Response:
    try:
        return Response(make())
    except RuntimeError:
        return Response(UNREADABLE, status=status.HTTP_503_SERVICE_UNAVAILABLE)


class StorageView(APIView):
    """GET /api/settings/storage/"""

    permission_classes = [IsAuthenticated, CanManageFeeder]  # the same people as the mail server settings

    def get(self, request):
        return _answer(storage_status.describe)


class StorageTestView(APIView):
    """POST /api/settings/storage/test/"""

    permission_classes = [IsAuthenticated, CanManageFeeder]

    def post(self, request):
        return _answer(storage_status.check)
