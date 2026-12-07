"""
GET /api/health/

Cheap liveness + dependency probe used by:
- Docker Compose healthcheck for the `suspicious` service
- External monitoring (Tempo trace browser sidebar, future alerting)
- Operators tailing `make status`

Subsystem probes:
- db     : `SELECT 1` against the Django default connection
- redis  : `cache.set` + `cache.get` round-trip on the Django cache (Valkey)
- broker : connect to the Celery broker (informational, never fails the probe)
- cortex : HTTP HEAD against the configured Cortex base URL (informational)
- disk   : free space of the monitored filesystems (informational: a full disk is an alert, not a restart;
           see common/disk_monitor.py)

HTTP status:
- 200 when db + redis are healthy (Cortex flaps must not restart the container:
  app already degrades gracefully via tenacity + circuit breaker)
- 503 when either DB or Redis is unreachable

Endpoint is unauthenticated by design: Docker healthchecks cannot present
auth, and the payload only reveals subsystem reachability, not sensitive state.

Closes audit findings O7 + R9 (`docs/superpowers/specs/2026-05-06-audit/`).
"""
from __future__ import annotations

import logging

import requests
from django.core.cache import cache
from django.db import connection
from django.http import JsonResponse
from rest_framework.permissions import AllowAny
from rest_framework.views import APIView

logger = logging.getLogger(__name__)


_CORTEX_PROBE_TIMEOUT_S = 2.0


class HealthView(APIView):
    """Liveness + dependency status."""

    permission_classes = [AllowAny]
    authentication_classes: list = []
    throttle_classes: list = []

    def get(self, request, *args, **kwargs):
        db_ok = _check_db()
        redis_ok = _check_redis()
        broker_ok = _check_broker()
        cortex_ok = _check_cortex()

        critical_failed = [
            name for name, ok in (("db", db_ok), ("redis", redis_ok)) if not ok
        ]
        http_status = 200 if not critical_failed else 503

        disk = _check_disk()
        body = {
            "status": "ok" if not critical_failed else "degraded",
            "checks": {
                "db": db_ok,
                "redis": redis_ok,
                "broker": broker_ok,
                "cortex": cortex_ok,
            },
            "failed": critical_failed,
            "disk": disk,
        }
        return JsonResponse(body, status=http_status)


def _check_disk() -> dict:
    """{"status": ok|warn|critical, "paths": [...]}; never raises and never changes the HTTP status."""
    try:
        from common import disk_monitor

        rows = disk_monitor.evaluate()
        return {"status": disk_monitor.worst(rows),
                "paths": [{k: r[k] for k in ("label", "percent", "free", "level")} for r in rows]}
    except Exception:  # noqa: BLE001 -- the probe must answer whatever the disk check does
        logger.warning("health: disk probe failed", exc_info=True)
        return {"status": "unknown", "paths": []}


def _check_db() -> bool:
    try:
        with connection.cursor() as cur:
            cur.execute("SELECT 1")
        return True
    except Exception:
        logger.warning("health: db probe failed", exc_info=True)
        return False


def _check_redis() -> bool:
    try:
        cache.set("health:probe", "pong", timeout=5)
        return cache.get("health:probe") == "pong"
    except Exception:
        logger.warning("health: redis probe failed", exc_info=True)
        return False


def _check_broker() -> bool:
    """Informational: a down broker stalls submissions, but restarting the web
    container would not fix it, so it must not fail the Docker healthcheck."""
    try:
        from celery import current_app
        with current_app.connection_for_read() as conn:
            conn.ensure_connection(max_retries=0, timeout=_CORTEX_PROBE_TIMEOUT_S)
        return True
    except Exception:
        logger.warning("health: broker probe failed", exc_info=True)
        return False


def _check_cortex() -> bool | None:
    """Return True/False on a real probe, None when Cortex isn't configured."""
    try:
        from cortex_job.cortex_utils.cortex_and_job_management import API_URL
    except Exception: # pragma: no cover: defensive import
        return None

    url = (API_URL or "").rstrip("/")
    if not url or url == "https://cortex.example.com":
        return None

    try:
        resp = requests.get(
            f"{url}/api/status",
            timeout=_CORTEX_PROBE_TIMEOUT_S,
            proxies={"http": "", "https": ""},
        )
    except requests.RequestException:
        return False
    return resp.status_code < 500
