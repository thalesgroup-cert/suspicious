"""Connector management endpoints (Admin/CERT only).

Secret config fields are masked on read; on write they are routed to Vault
via set_secret and are NEVER persisted to the RuntimeConfig DB row.
Non-secret fields are written to RuntimeConfig as before."""
import copy
import inspect
import logging
from dataclasses import asdict
from pathlib import Path

from django.db import transaction
from django.utils import timezone
from rest_framework import status
from rest_framework.generics import ListAPIView
from rest_framework.pagination import LimitOffsetPagination
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from api.permissions.settings import IsAdminOrCERT
from api.serializers.connectors import (
    ConnectorDeliverySerializer,
    ConnectorSerializer,
)
from common.http_client import breaker_state
from connectors.base import URL_ERROR, PROVIDER_KIND_ANALYSIS, HealthStatus, _dotted_get, url_errors
from connectors.delivery import get_state
from connectors.engines import enabled_engines
from connectors.models import ConnectorDelivery, ConnectorState
from connectors.registry import registry
from settings import page_values
from settings.management.commands.seed_config import _strip_secrets as strip_file_secrets
from settings.config import SECRET_FIELDS, get_config, get_section, invalidate_cache
from suspicious._config_common import settings_get
from suspicious.secrets import SecretStoreUnavailable, get_secret, set_secret, ui_overrides

logger = logging.getLogger("api.connectors")

SECRET_MASK = "********"  # noqa: S105  # the display mask, not a password


def _connector_or_none(name: str):
    try:
        return registry.get(name)
    except KeyError:
        return None


def _required_field_filled(name: str, field, section: dict) -> bool:
    if field.type == "secret":
        key = f"integrations.{name}.{field.key}"
        return bool(get_secret(key) or settings_get(key, ""))
    return bool(_dotted_get(section, field.key))


def _is_inert(name: str) -> bool:
    """Whether the connector's instance says it cannot work yet; an instance that fails to
    build counts as inert. Never calls health_check (it may do network I/O)."""
    try:
        return registry.instantiate(name).is_inert()
    except Exception as exc:  # noqa: BLE001
        logger.warning("connector %s could not be instantiated: %s", name, type(exc).__name__)
        return True


def _sync_dev_engine_rows(name: str) -> None:
    """A dev-only engine (Connector.deactivate_when_empty) keeps its Analyzer rows active only while it
    is enabled and can work: the Settings weight guard counts active rows. Re-enabling needs nothing
    here: the engine reactivates a row when it uses it."""
    from cortex_job.models import Analyzer

    if not getattr(registry.get(name), "deactivate_when_empty", False):
        return
    if not get_state(name).enabled or _is_inert(name):
        Analyzer.objects.filter(source=name).update(is_active=False)


def _compute_status(name: str, config_schema, enabled: bool, section: dict) -> str:
    """Disabled/partial/connected: mirrors Watcher's own connector status
    logic. No 'disconnected' state: Watcher's badge config defines one but
    its _compute_status never returns it."""
    if not enabled:
        return "disabled"
    required = [f for f in config_schema if f.required]
    if not required:
        return "connected"
    filled = [f for f in required if _required_field_filled(name, f, section)]
    return "connected" if len(filled) == len(required) else "partial"


def _setup_guide(cls) -> str:
    """The SETUP.md beside the connector's module, "" when a connector ships none."""
    try:
        return Path(inspect.getfile(cls)).with_name("SETUP.md").read_text(encoding="utf-8")
    except (OSError, TypeError, UnicodeDecodeError):
        return ""


def _serialize_connector(name: str) -> dict:
    cls = registry.get(name)
    manifest = cls.manifest
    state = get_state(name)
    section = get_section(f"integrations.{name}")
    breaker = breaker_state(name)
    return {
        "name": manifest.name,
        "version": manifest.version,
        "description": manifest.description,
        "author": manifest.author,
        "docs_url": manifest.docs_url,
        "setup_guide": _setup_guide(cls),
        "category": manifest.category,
        "events": list(manifest.events),
        "schedules": [asdict(s) for s in manifest.schedules],
        "config_schema": [asdict(f) for f in manifest.config_schema],
        "enabled": state.enabled,
        "enabled_by_default": manifest.enabled_by_default,
        "status": "partial" if state.enabled and _is_inert(name)
        else _compute_status(name, manifest.config_schema, state.enabled, section),
        "last_health_ok": state.last_health_ok,
        "last_health_detail": state.last_health_detail,
        "last_health_at": state.last_health_at,
        "breaker": breaker["state"],
        "breaker_since": breaker["since"],
    }


class EnabledConnectorsView(APIView):
    """Names of the currently-enabled connectors. Unlike ConnectorListView this
    leaks no config/schema/health detail, so any authenticated user (e.g. an
    investigator deciding whether to show a "Push to TheHive" button) can read
    it."""

    permission_classes = [IsAuthenticated]

    def get(self, request):
        return Response({
            "enabled": [n for n in registry.names() if get_state(n).enabled],
            "analysis_engine": bool(enabled_engines()),
        })


class ConnectorListView(APIView):
    permission_classes = [IsAuthenticated, IsAdminOrCERT]

    def get(self, request):
        data = [_serialize_connector(name) for name in registry.names()]
        return Response({
            "connectors": ConnectorSerializer(data, many=True).data,
            "load_errors": registry.errors,
        })


class ConnectorStateView(APIView):
    permission_classes = [IsAuthenticated, IsAdminOrCERT]

    def patch(self, request, name: str):
        if _connector_or_none(name) is None:
            return Response(status=status.HTTP_404_NOT_FOUND)
        enabled = request.data.get("enabled")
        if not isinstance(enabled, bool):
            return Response({"detail": "'enabled' must be a boolean."},
                            status=status.HTTP_400_BAD_REQUEST)
        kind = registry.get(name).manifest.provides
        with transaction.atomic():
            if kind:  # lock the kind's state rows so concurrent toggles cannot both pass a check
                for other in registry.providers(kind):
                    get_state(other)
                list(ConnectorState.objects.select_for_update().filter(name__in=registry.providers(kind)))
            # Only a general-purpose engine (Cortex) can be the last one; a partial engine
            # (ai_model: mail_archive only) is never guarded and never counts as a fallback.
            if (
                not enabled
                and kind == PROVIDER_KIND_ANALYSIS
                and registry.get(name).general_purpose
                and get_state(name).enabled
                and not any(
                    get_state(other).enabled and registry.get(other).general_purpose
                    and not _is_inert(other)
                    for other in registry.providers(kind) if other != name
                )
            ):
                if request.data.get("force") is not True:
                    return Response({
                        "detail": (
                            f"{name} is the last enabled analysis connector. Disabling it "
                            "stops all new analysis from that connector: new cases get no "
                            "analysis until an analysis connector is enabled. Disable it anyway?"
                        ),
                        "code": "last_analysis_connector",
                    }, status=status.HTTP_409_CONFLICT)
                logger.warning("last analysis connector %s force-disabled by %s",
                               name, request.user)
            state = get_state(name)
            state.enabled = enabled
            state.save(update_fields=["enabled", "updated_at"])
            _sync_dev_engine_rows(name)
        return Response(ConnectorSerializer(_serialize_connector(name)).data)


def _mask_secrets(section: dict, section_name: str) -> dict:
    """Replace every Vault-overlaid secret leaf with the mask (handles
    sub-section SECRET_FIELDS entries like integrations.misp.instances.primary)."""
    masked = dict(section)
    for sec, leaves in SECRET_FIELDS.items():
        if sec == section_name:
            for leaf in leaves:
                if masked.get(leaf):
                    masked[leaf] = SECRET_MASK
        elif sec.startswith(section_name + "."):
            sub_path = sec[len(section_name) + 1:].split(".")
            node = masked
            for part in sub_path:
                node = node.get(part) if isinstance(node, dict) else None
                if node is None:
                    break
            if isinstance(node, dict):
                for leaf in leaves:
                    if node.get(leaf):
                        node[leaf] = SECRET_MASK
    return masked


def _apply_to_secret_leaves(payload: dict, schema, action) -> dict:
    """Deep-copy ``payload`` and call ``action(parent_dict, leaf_key)`` on every
    secret-typed leaf present in it. The schema is the authoritative source of
    which fields are secret: never SECRET_FIELDS, so connector-defined secrets
    are handled even if they are absent from that static map."""
    cleaned = copy.deepcopy(payload)
    for field in schema:
        if field.type != "secret":
            continue
        parts = field.key.split(".")
        node = cleaned
        for part in parts[:-1]:
            node = node.get(part) if isinstance(node, dict) else None
            if node is None:
                break
        if isinstance(node, dict):
            action(node, parts[-1])
    return cleaned


def _strip_secret_leaves(payload: dict, schema) -> dict:
    """Copy of payload with every secret-typed leaf removed, so secrets are
    never persisted to the RuntimeConfig DB row."""
    return _apply_to_secret_leaves(
        payload, schema, lambda node, leaf: node.pop(leaf, None)
    )


def _mask_secret_leaves(payload: dict, schema) -> dict:
    """Copy of payload with every secret-typed leaf that is present replaced by
    the mask: used for the response body so cleartext secrets are never echoed."""
    def mask(node, leaf):
        if leaf in node:
            node[leaf] = SECRET_MASK

    return _apply_to_secret_leaves(payload, schema, mask)


def _merged(saved: dict, sent: dict) -> dict:
    """``sent`` over ``saved``, section by section: the page sends only the fields it shows."""
    out = dict(saved)
    for key, value in sent.items():
        out[key] = _merged(out[key], value) if isinstance(value, dict) and isinstance(out.get(key), dict) else value
    return out


class ConnectorConfigView(APIView):
    permission_classes = [IsAuthenticated, IsAdminOrCERT]

    def get(self, request, name: str):
        if _connector_or_none(name) is None:
            return Response(status=status.HTTP_404_NOT_FOUND)
        section_name = f"integrations.{name}"
        return Response({
            "config": _mask_secrets(get_section(section_name), section_name)
        })

    def put(self, request, name: str):
        cls = _connector_or_none(name)
        if cls is None:
            return Response(status=status.HTTP_404_NOT_FOUND)
        schema = cls.manifest.config_schema
        payload = request.data if isinstance(request.data, dict) else {}

        from settings.models import RuntimeConfig
        key = f"integrations.{name}"
        # The row itself, not the 60 s cache: changes are measured against it.
        row = RuntimeConfig.objects.filter(scope="backend", key=key).first()
        saved = row.value if row else get_config(key)
        saved = saved if isinstance(saved, dict) else {}
        merged = _merged(saved, payload)  # the page sends only what changed

        errors = {}
        secret_writes = []
        for field in schema:
            if field.type == "secret":
                value = _dotted_get(payload, field.key)
                if value not in (None, SECRET_MASK):
                    secret_writes.append(
                        (f"integrations.{name}.{field.key}", value, field.key)
                    )
                continue
            value = _dotted_get(merged, field.key)
            if field.required and value in (None, ""):
                errors[field.key] = "this field is required"
            elif value is not None and field.type == "int" and not isinstance(value, int):
                errors[field.key] = "must be an integer"
            elif value is not None and field.type == "bool" and not isinstance(value, bool):
                errors[field.key] = "must be a boolean"
        errors = {**url_errors(schema, merged), **errors}
        if errors:
            return Response({"errors": errors}, status=status.HTTP_400_BAD_REQUEST)

        for vault_key, value, field_key in secret_writes:
            try:
                set_secret(vault_key, value)
            except SecretStoreUnavailable:
                return Response(
                    {"errors": {field_key: "secret store not configured"}},
                    status=status.HTTP_409_CONFLICT,
                )
            except Exception as exc: # noqa: BLE001  # surface any Vault write failure as 502
                # Not logger.exception(): the traceback/exception message can
                # echo back the failed HTTP request (hvac wraps requests
                # errors, which sometimes embed the request body): and that
                # body is exactly the secret `value` this loop is writing.
                # Log the exception's type only, never its string form.
                logger.error(
                    "Vault write failed for secret '%s' (%s)", vault_key, type(exc).__name__
                )
                return Response(
                    {"errors": {field_key: "secret store write failed"}},
                    status=status.HTTP_502_BAD_GATEWAY,
                )

        # ``saved`` may come from settings.json, which also holds secrets no schema declares.
        non_secret = strip_file_secrets(key, _strip_secret_leaves(merged, schema))
        sent = strip_file_secrets(key, _strip_secret_leaves(payload, schema))
        RuntimeConfig.objects.update_or_create(
            scope="backend", key=key,
            defaults={"value": non_secret,
                      "page_values": page_values.record(row.page_values if row else {}, saved, sent)},
        )
        invalidate_cache(key)
        _sync_dev_engine_rows(name)
        return Response({"config": _mask_secret_leaves(_merged(non_secret, payload), schema)})


def cls_schema(name: str):
    cls = _connector_or_none(name)
    return cls.manifest.config_schema if cls else ()


class ConnectorTestView(APIView):
    permission_classes = [IsAuthenticated, IsAdminOrCERT]

    def post(self, request, name: str):
        if _connector_or_none(name) is None:
            return Response(status=status.HTTP_404_NOT_FOUND)
        try:
            connector = registry.instantiate(name)
            # A url saved before the check existed (or in settings.json) is reported, not used.
            bad = url_errors(connector.manifest.config_schema, connector.config)
            if bad:
                health = HealthStatus(ok=False, detail="invalid saved url in " + ", ".join(
                    f"'{key}'" for key in bad) + f": {URL_ERROR}")
            else:
                health = connector.health_check()
        except Exception as exc: # noqa: BLE001  # surface as failed health
            health = HealthStatus(ok=False, detail=str(exc))
        try:
            masked = ui_overrides([f"integrations.{name}.{f.key}" for f in cls_schema(name) if f.type == "secret"])
        except Exception:  # noqa: BLE001  # a note must never fail the test button
            masked = []
        if masked:
            fields = ", ".join(k.rsplit(".", 1)[-1] for k in masked)
            health = HealthStatus(ok=health.ok, detail=f"{health.detail}. A value saved in the UI overrides "
                                  f"settings.json for {fields}".lstrip(". "))
        state = get_state(name)
        state.last_health_ok = health.ok
        state.last_health_detail = health.detail
        state.last_health_at = timezone.now()
        state.save(update_fields=[
            "last_health_ok", "last_health_detail", "last_health_at", "updated_at",
        ])
        return Response({"ok": health.ok, "detail": health.detail})


class ConnectorDeliveriesView(ListAPIView):
    permission_classes = [IsAuthenticated, IsAdminOrCERT]
    serializer_class = ConnectorDeliverySerializer
    pagination_class = LimitOffsetPagination

    def get_queryset(self):
        return ConnectorDelivery.objects.filter(
            connector=self.kwargs["name"]
        ).order_by("-created_at")
