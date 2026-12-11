"""URL evidence, built in: what the address of a link shows by itself, as points. No Cortex, no account, nothing leaves the platform.

One analyzer, ``Suspicious_URL_Evidence``. In this first release it only records: the report carries the points and the
reason for each (level ``info``), so analysts can read what it would have said on real cases, and it never votes.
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
from connectors.contrib.domain_intel.connector import _result, _skipped, company_domains
from connectors.contrib.domain_intel.names import registrable

from connectors.contrib.watcher.brand import watcher_brand

from .facts import evaluate, total

URL_EVIDENCE = "Suspicious_URL_Evidence"
DEFAULT_WEIGHT = 0.1  # tier 3: informs the verdict once it counts, never drives it


class UrlEvidenceConnector(Connector):
    manifest = ConnectorManifest(
        name="url_evidence",
        version="1.0.0",
        author="Thales CERT",
        category="Analysis",
        description=(
            "Built-in URL checks read from the address alone (a domain before the @, a disguised IP, a free or dynamic host, "
            "the company name on another host, an address or another URL inside the link). Records points and reasons in a "
            "report; it does not vote yet. Nothing leaves the platform."
        ),
        provides=PROVIDER_KIND_ANALYSIS,
        enabled_by_default=False,
        config_schema=(),
    )

    def health_check(self) -> HealthStatus:
        keywords, domains = watcher_brand()
        n = len(company_domains() | domains)
        return HealthStatus(ok=True, detail=f"recording only; {n} company domains and {len(keywords)} Watcher keywords for the brand check")

    def catalog(self, data_type: str | None = None, name: str | None = None) -> list[CatalogEntry]:
        entries = [CatalogEntry(URL_EVIDENCE, URL_EVIDENCE, ("url",), weight=DEFAULT_WEIGHT)]
        if name:
            return [e for e in entries if e.name == name]
        if data_type:
            return [e for e in entries if data_type in e.data_types]
        return entries

    def start(self, analyzer: CatalogEntry, data_type: str, value) -> StartResult | None:
        text = str(value or "").strip()
        if analyzer.name != URL_EVIDENCE or data_type != "url" or not text:
            return None
        from connectors.contrib.domain_intel.connector import _host

        host = _host("url", text)
        # An IP address or a single-label host has no registered domain, so it can be neither ours nor allow-listed: judge it.
        if host and registrable(host) is not None and _skipped(host):
            return None  # the company's own site, or one an administrator allow-listed
        keywords, watcher_domains = watcher_brand()
        facts = evaluate(text, company_domains() | watcher_domains, keywords)
        if not facts:
            return None  # nothing to say is not a verdict
        points = total(facts)
        return _result(
            "url", "info", "UrlEvidence", "Points", str(points),
            {"threat": "url shows signs of abuse", "points": points, "mode": "log",
             "facts": [{"key": f.key, "group": f.group, "points": f.points, "reason": f.note} for f in facts]},
        )

    def fetch(self, job_id: str) -> FetchResult:
        return FetchResult(FETCH_GONE)  # an instant engine keeps nothing
