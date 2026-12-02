"""What Watcher knows about a domain, as context. Watcher does not analyse a mail; this shows an analyst what its own
monitoring says about the domains in a case, without saying what the verdict should be.

One analyzer, ``Watcher_Context_1_0``. It reads what the ``watcher`` connector has already copied (the monitored and legitimate
domains, the confirmed and suspected detections), so it calls nothing and works while Watcher is down. The report is always level
``info``: it never votes. A domain Watcher does not mention gets no report.
"""
from __future__ import annotations

from connectors.base import (
    FETCH_GONE,
    PROVIDER_KIND_ANALYSIS,
    CatalogEntry,
    Connector,
    ConnectorManifest,
    FetchResult,
    HealthStatus,
    StartResult,
)
from connectors.contrib.domain_intel.connector import _host, _result
from connectors.contrib.domain_intel.names import registrable
from connectors.contrib.watcher.threats import detection

WATCHER_CONTEXT = "Watcher_Context_1_0"
DEFAULT_WEIGHT = 0.1

RATINGS = {
    1: "Unknown",
    2: "Suspicious, not harmful",
    3: "Suspicious, likely harmful (registered)",
    4: "Suspicious, likely harmful (available or disabled)",
    5: "Malicious (registered)",
    6: "Malicious (available or disabled)",
}
_DETAILS = ("registrar", "domain_created_at", "domain_expiry", "ip", "web_status", "takedown_request", "legal_team",
            "blocking_request", "udrp_status")


def _candidates(host: str) -> list[str]:
    reg = registrable(host)
    return [host] + ([reg.domain] if reg is not None and reg.domain != host else [])


def facts_for(host: str) -> list[dict]:
    """What Watcher says about ``host`` (or its registered domain), one entry per kind."""
    from settings.models import WatcherLegitDomain, WatcherMonitoredDomain

    names = _candidates(host)
    found: list[dict] = []
    for row in WatcherMonitoredDomain.objects.filter(domain__value__in=names).select_related("domain"):
        payload = row.raw_payload if isinstance(row.raw_payload, dict) else {}
        rating = payload.get("legitimacy")
        rating = rating if isinstance(rating, int) and not isinstance(rating, bool) else None
        found.append({
            "kind": "monitored", "domain": row.domain.value, "rating": rating, "rating_label": RATINGS.get(rating, "Not rated"),
            "details": {k: payload[k] for k in _DETAILS if payload.get(k) not in (None, "", False)},
        })
    for row in WatcherLegitDomain.objects.filter(domain__value__in=names).select_related("domain"):
        found.append({"kind": "legitimate", "domain": row.domain.value})
    for name in names:
        hit = detection(name)
        if hit:
            found.append({"kind": "detection", "domain": name, **hit})
    return found


def _summary(facts: list[dict]) -> str:
    parts = []
    for f in facts:
        if f["kind"] == "monitored":
            parts.append(f"monitored, rated {f['rating']} ({f['rating_label']})" if f["rating"] else "monitored, not rated")
        elif f["kind"] == "legitimate":
            parts.append("listed as a legitimate domain")
        else:
            parts.append(f"{f['status']} look-alike detection")
    return "; ".join(parts)


class WatcherContextConnector(Connector):
    manifest = ConnectorManifest(
        name="watcher_context",
        version="1.0.0",
        author="Thales CERT",
        category="Threat Intelligence",
        description=(
            "Shows what Watcher knows about the domains in a case (monitored and its rating, legitimate, confirmed or "
            "suspected look-alike) as context. Reads what the watcher connector already copied; calls nothing; never votes."
        ),
        provides=PROVIDER_KIND_ANALYSIS,
        enabled_by_default=False,
        config_schema=(),
    )

    def health_check(self) -> HealthStatus:
        from settings.models import WatcherLegitDomain, WatcherMonitoredDomain

        monitored, legit = WatcherMonitoredDomain.objects.count(), WatcherLegitDomain.objects.count()
        if not (monitored or legit):
            return HealthStatus(ok=False, detail="nothing copied from Watcher yet: enable the watcher connector")
        return HealthStatus(ok=True, detail=f"{monitored} monitored and {legit} legitimate domains copied from Watcher")

    def catalog(self, data_type: str | None = None, name: str | None = None) -> list[CatalogEntry]:
        entries = [CatalogEntry(WATCHER_CONTEXT, WATCHER_CONTEXT, ("url", "domain", "mail"), weight=DEFAULT_WEIGHT)]
        if name:
            return [e for e in entries if e.name == name]
        if data_type:
            return [e for e in entries if data_type in e.data_types]
        return entries

    def start(self, analyzer: CatalogEntry, data_type: str, value) -> StartResult | None:
        if analyzer.name != WATCHER_CONTEXT:
            return None
        host = _host(data_type, str(value or ""))
        if not host:
            return None
        facts = facts_for(host)
        if not facts:
            return None  # Watcher says nothing about it
        return _result(
            data_type, "info", "Watcher", "Context", _summary(facts),
            {"threat": "known to Watcher", "domain": host, "summary": _summary(facts), "facts": facts},
        )

    def fetch(self, job_id: str) -> FetchResult:
        return FetchResult(FETCH_GONE)
