"""GET /api/blocklist/<kind>/: the indicators of recent, still-Dangerous cases, for proxies, DNS and firewalls to poll."""
from __future__ import annotations

import hashlib
import json
import logging

from django.core.cache import cache
from django.http import HttpResponse
from django.utils import timezone
from drf_spectacular.utils import OpenApiParameter, OpenApiResponse, extend_schema
from rest_framework.exceptions import NotFound, ValidationError
from rest_framework.views import APIView

from api.permissions.blocklist import CanReadBlocklist
from api.utils.blocklist import DEFAULT_DAYS, DEFAULT_LIMIT, KINDS, MAX_DAYS, MAX_LIMIT, indicators

logger = logging.getLogger(__name__)
CACHE_SECONDS = 60


def _int(request, name: str, default: int, low: int, high: int) -> int:
    raw = request.query_params.get(name)
    if raw in (None, ""):
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ValidationError({name: "Must be a whole number."}) from None
    if not low <= value <= high:
        raise ValidationError({name: f"Must be between {low} and {high}."})
    return value


@extend_schema(
    tags=["Blocklist"],
    parameters=[
        OpenApiParameter("days", int, description=f"Cases of the last N days (1 to {MAX_DAYS}, default {DEFAULT_DAYS})."),
        OpenApiParameter("limit", int, description=f"At most N indicators (default {DEFAULT_LIMIT}, max {MAX_LIMIT})."),
        OpenApiParameter("fmt", str, enum=["text", "json"], description="text: one indicator per line (default). Not called format: DRF reserves that name."),
    ],
    responses={200: OpenApiResponse(description="Indicators"), 304: OpenApiResponse(description="Unchanged"),
               404: OpenApiResponse(description="Unknown kind")},
)
class BlocklistView(APIView):
    """kind is domains, urls, ips or hashes. Authenticate with ``Authorization: Token <token>`` of an Admin or CERT account, or of a
    ``BlocklistReader`` service account (``manage.py create_service_token blocklist``).
    ETag and If-None-Match are honoured, so a poller that sends them pays for the change only."""

    permission_classes = [CanReadBlocklist]

    def get(self, request, kind: str):
        if kind not in KINDS:
            raise NotFound("Unknown kind.")
        days = _int(request, "days", DEFAULT_DAYS, 1, MAX_DAYS)
        limit = _int(request, "limit", DEFAULT_LIMIT, 1, MAX_LIMIT)
        fmt = request.query_params.get("fmt", "text")
        if fmt not in ("text", "json"):
            raise ValidationError({"fmt": "Must be text or json."})

        key = f"blocklist:{kind}:{days}:{limit}"
        values = cache.get(key)
        if values is None:
            values = indicators(kind, days, limit)
            cache.set(key, values, CACHE_SECONDS)

        if fmt == "json":
            body = json.dumps({"kind": kind, "days": days, "count": len(values), "generated_at": timezone.now().isoformat(),
                               "items": values}, separators=(",", ":"))
            ctype = "application/json"
            etag_basis = json.dumps(values)  # not the timestamp: an unchanged list keeps its ETag
        else:
            body = "".join(f"{v}\n" for v in values)
            ctype = "text/plain; charset=utf-8"
            etag_basis = body
        etag = '"' + hashlib.sha256(etag_basis.encode()).hexdigest()[:32] + '"'
        if request.headers.get("If-None-Match") == etag:
            response = HttpResponse(status=304)
        else:
            response = HttpResponse(body, content_type=ctype)
        response["ETag"] = etag
        response["Cache-Control"] = f"private, max-age={CACHE_SECONDS}"
        response["X-Blocklist-Count"] = str(len(values))
        logger.info("blocklist %s served to %s: %d indicators (days=%d, %s)", kind, request.user.get_username(),
                    len(values), days, "304" if response.status_code == 304 else fmt)
        return response
