"""OCSF export connector: the on/off switch for `GET /api/cases/<id>/report.ocsf.json`. No events."""
from __future__ import annotations

from connectors.base import Connector, ConnectorManifest, HealthStatus


class OcsfConnector(Connector):
    manifest = ConnectorManifest(
        name="ocsf",
        version="1.0.0",
        author="Thales CERT",
        category="SIEM",
        description=(
            "Serves a finalised case as an OCSF 1.9.0 Detection Finding at /api/cases/<id>/report.ocsf.json, "
            "to anyone who can open the case. Sends nothing on its own."
        ),
        events=(),
        enabled_by_default=False,
    )

    def health_check(self) -> HealthStatus:
        return HealthStatus(ok=True, detail="no outside service")
