"""MISP connector — pushes finalised cases as MISP events/objects."""
from __future__ import annotations

import logging

from case_handler.models import Case
from common.http_client import make_session
from connectors.base import (
    ConfigField,
    Connector,
    ConnectorManifest,
    HealthStatus,
    EVENT_CASE_FINALISED,
    EVENT_CASE_REASSESSED,
)

from .service import MISPService

logger = logging.getLogger("connectors.contrib.misp")


class MISPConnector(Connector):
    manifest = ConnectorManifest(
        name="misp",
        version="1.0.1",
        author="Thales CERT",
        category="Threat Intelligence",
        description="Push finalised cases (mail object, artifacts, IOCs) to MISP; "
                    "Suspicious/Dangerous verdicts are also copied to the second MISP's monthly event.",
        config_schema=(
            ConfigField("instances.primary.url", "url", required=True,
                        help="First MISP: every finished case, one event each, your organisation only"),
            ConfigField("instances.primary.api_key", "secret", required=True),
            ConfigField("instances.primary.ssl_verify", "bool", default=True),
            ConfigField("instances.secondary.url", "url",
                        help="Optional second MISP: Suspicious and Dangerous only, one monthly event set to all communities"),
            ConfigField("instances.secondary.api_key", "secret"),
            ConfigField("instances.secondary.ssl_verify", "bool", default=True),
        ),
        events=(EVENT_CASE_FINALISED, EVENT_CASE_REASSESSED),
        enabled_by_default=True,
    )

    def health_check(self) -> HealthStatus:
        from .config_loader import instance_section
        primary = instance_section("primary")
        url, key = primary.get("url"), primary.get("api_key")
        if not url or not key:
            return HealthStatus(ok=False, detail="primary url/api_key not configured")
        try:
            response = make_session().get(
                f"{url.rstrip('/')}/servers/getVersion",
                headers={"Authorization": key, "Accept": "application/json"},
                timeout=10,
                verify=bool(primary.get("ssl_verify", True)),
            )
            response.raise_for_status()
            return HealthStatus(ok=True, detail=f"MISP {response.json().get('version', '?')}")
        except Exception as exc:  # noqa: BLE001 — health check must not raise
            return HealthStatus(ok=False, detail=str(exc))

    def on_case_finalised(self, event) -> None:
        case = Case.objects.get(pk=event.case_id)
        MISPService(primary=True).update_misp(case)

    def on_case_reassessed(self, event) -> None:
        """A re-analysis raised the verdict: the same idempotent update. Objects already in the event are
        skipped; the detection tag is replaced; the Suspicious and Dangerous objects now go to the monthly event."""
        self.on_case_finalised(event)
