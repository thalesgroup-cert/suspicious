import re

from knox.auth import TokenAuthentication
from rest_framework import exceptions
from rest_framework.permissions import SAFE_METHODS

KNOX_COOKIE_NAME = "knox_token"

SESSION_INDICATOR_COOKIE = "session_active"

# A feed account holds read_blocklist and nothing else: its token is for the feed path only. Any other signed-in
# endpoint (stats, home summary, profile, submissions) answers it 403. The health probe sets no authentication, so a
# poller can still call it.
FEED_ONLY_PERMISSIONS = frozenset({"read_blocklist"})
FEED_PATH = "/api/blocklist/"
# GETs a read-only key is refused too: they write (profile row, feeder settings row, a queued preview render) or answer
# with credentials that can write (the service configuration).
READ_ONLY_REFUSED = re.compile(r"/api/(profile/|config/|settings/email-feeder/|cases/\d+/mail-preview\.png)")


def is_read_only_key(token) -> bool:
    from profiles.models import APIKey

    return APIKey.objects.filter(auth_token=token, read_only=True).exists()


def _keep_to_scope(request, result):
    """``result`` is Knox's (user, token) or None. Refuse a write with a read-only key, and an account that only holds
    the feed permission outside the feed."""
    if result is not None and (request.method not in SAFE_METHODS or READ_ONLY_REFUSED.match(request.path_info)):
        if is_read_only_key(result[1]):
            raise exceptions.PermissionDenied("This API key is read only.")
    if result is None or request.path.startswith(FEED_PATH):
        return result
    from profiles.roles import role_permission_codes

    if role_permission_codes(result[0]) == FEED_ONLY_PERMISSIONS:
        raise exceptions.PermissionDenied("This token reads the blocklist feed only.")
    return result


class KnoxHeaderAuthentication(TokenAuthentication):
    """Knox's ``Authorization: Token`` authentication, with a feed account kept to the feed."""

    def authenticate(self, request):
        return _keep_to_scope(request, super().authenticate(request))


class KnoxCookieAuthentication(TokenAuthentication):
    """
    Knox token authentication that reads the token from an httpOnly cookie
    instead of the Authorization header.

    This prevents XSS from stealing the token via localStorage, which is
    critical on a platform that processes attacker-controlled email content.

    Falls through (returns None) when the cookie is absent so that the
    standard Knox TokenAuthentication class (for API clients using the
    Authorization header) can still be tried next.
    """

    def authenticate(self, request):
        token = request.COOKIES.get(KNOX_COOKIE_NAME)
        if not token:
            return None
        return _keep_to_scope(request, self.authenticate_credentials(token.encode("utf-8")))


# drf-spectacular describes Knox's class by its exact path. This reuses its own definition for the subclass, so the
# published ``knoxApiToken`` scheme is the same as before (api/tests/test_service_token_scope.py checks it).
from drf_spectacular.contrib.knox_auth_token import KnoxTokenScheme  # noqa: E402


class KnoxHeaderScheme(KnoxTokenScheme):
    target_class = "api.authentication.KnoxHeaderAuthentication"
