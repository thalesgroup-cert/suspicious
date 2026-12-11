"""Hypercare: a case reported by someone on the hypercare list is always sent to the SOC (TheHive alert, or a mail to
the CERT users when TheHive is off), whatever its verdict, as an automatic challenge."""
from __future__ import annotations

import logging

from case_handler.models import Case
from connectors.base import EVENT_CASE_FINALISED, ConfigField, Connector, ConnectorManifest, HealthStatus

logger = logging.getLogger("connectors.contrib.hypercare")


def _listed(config) -> set[str]:
    raw = str(config.get("reporters") or "").replace(";", ",").replace("\n", ",")
    return {a.strip().lower() for a in raw.split(",") if a.strip()}


class HypercareConnector(Connector):
    manifest = ConnectorManifest(
        name="hypercare",
        version="1.0.0",
        author="Thales CERT",
        category="Notifications",
        description="Always send the cases of the listed reporters (executives, for example) to the SOC once they "
                    "are finalised, as an automatic challenge: a TheHive alert, or a mail to the CERT users when "
                    "TheHive is off. The verdict is not changed.",
        config_schema=(
            ConfigField("reporters", "str", required=True,
                        help="Reporter email addresses (or usernames), comma-separated."),
        ),
        events=(EVENT_CASE_FINALISED,),
        enabled_by_default=False,
    )

    def health_check(self) -> HealthStatus:
        n = len(_listed(self.config))
        if not n:
            return HealthStatus(ok=False, detail="no reporter listed")
        return HealthStatus(ok=True, detail=f"{n} reporter(s) on the hypercare list")

    def on_case_finalised(self, event) -> None:
        from tasp.services.challenge import run_hypercare_challenge

        listed = _listed(self.config)
        if not listed or event.status != "Done":
            return
        case = Case.objects.select_related("reporter").get(pk=event.case_id)
        who = {(case.reporter.email or "").strip().lower(), (case.reporter.username or "").strip().lower()} - {""}
        if not who & listed:
            return
        if run_hypercare_challenge(case, logger):
            logger.info("hypercare: case %s sent to the SOC", case.id)
