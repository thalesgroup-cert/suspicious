"""Domain intelligence, built in: no Cortex, no account. Two analyzers whose results are ordinary analyzer reports, so they
show in the case, enter the verdict explanation and are weighted in Settings > Analyzer scoring.

- ``Lookalike_Domain_1_0``: the domain imitates one of the organisation's own (local, nothing leaves the platform).
- ``Domain_Age_RDAP_1_0``: how long ago the domain was registered, from RDAP. Optional (``rdap_enabled``, off by default):
  it asks the domain's registry about the analysed domain, and only about it.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from urllib.parse import urlsplit
from uuid import uuid4

from django.core.cache import cache

from connectors.base import (
    FETCH_GONE,
    FETCH_RESULT,
    PROVIDER_KIND_ANALYSIS,
    CatalogEntry,
    ConfigField,
    Connector,
    ConnectorManifest,
    FetchResult,
    HealthStatus,
    StartResult,
)

from .names import find_lookalike, registrable
from .rdap import registration_date

logger = logging.getLogger("connectors.contrib.domain_intel")

LOOKALIKE = "Lookalike_Domain_1_0"
DOMAIN_AGE = "Domain_Age_RDAP_1_0"
DEFAULT_WEIGHT = 0.1  # tier 3, below the 0.2 of a new analyzer: informs the verdict, does not drive it
DEFAULT_YOUNG_DAYS = 30
COMPANY_TTL = 60


def _host(data_type: str, value: str) -> str:
    """The host of a url, the domain itself, or the domain of a mail address."""
    text = (value or "").strip()
    if data_type == "mail":
        return text.rsplit("@", 1)[-1].lower() if "@" in text else ""
    if data_type == "url":
        try:
            return (urlsplit(text if "//" in text else f"//{text}").hostname or "").lower()
        except ValueError:
            return ""
    return text.lower().rstrip(".")


def company_domains() -> frozenset[str]:
    """The organisation's own domains (Watcher legit domains and its own), cached for a minute."""
    cached = cache.get("domain_intel:company")
    if cached is None:
        from connectors.contrib.misp.internal import company_domains as load

        cached = load()
        cache.set("domain_intel:company", cached, COMPANY_TTL)
    return cached


def _skipped(host: str) -> bool:
    """A domain nobody needs to judge: the company's own (or a subdomain), or one an administrator allow-listed."""
    from settings.models import AllowListDomain

    reg = registrable(host)
    if reg is None:
        return True
    own = {r.domain for r in (registrable(d) for d in company_domains()) if r}
    return reg.domain in own or AllowListDomain.objects.filter(domain__value__in={host, reg.domain}).exists()


def _result(data_type: str, level: str, namespace: str, predicate: str, value: str, full: dict) -> StartResult:
    finished = FetchResult(
        FETCH_RESULT, "Success",
        summary={"taxonomies": [{"level": level, "namespace": namespace, "predicate": predicate, "value": value}]},
        full={"results": [full]},
        data_type=data_type,
    )
    return StartResult(job_id=f"domain-intel-{uuid4().hex[:20]}", finished=finished)


class DomainIntelConnector(Connector):
    manifest = ConnectorManifest(
        name="domain_intel",
        version="1.0.0",
        author="Thales CERT",
        category="Analysis",
        description=(
            "Built-in domain checks: look-alikes of the organisation's own domains (local), and the age of a domain from "
            "RDAP (optional, off by default: it asks the domain's registry about the analysed domain). Results are analyzer "
            "reports, weighted in Settings > Analyzer scoring."
        ),
        provides=PROVIDER_KIND_ANALYSIS,
        enabled_by_default=False,
        config_schema=(
            ConfigField("rdap_enabled", "bool", default=False,
                        help="Ask the registry of each analysed domain when it was registered (RDAP)."),
            ConfigField("young_days", "int", default=DEFAULT_YOUNG_DAYS,
                        help="A domain registered less than this many days ago is reported as suspicious."),
        ),
    )

    def _rdap(self) -> bool:
        return self.config.get("rdap_enabled") is True

    def _young_days(self) -> int:
        try:
            return max(1, int(self.config.get("young_days") or DEFAULT_YOUNG_DAYS))
        except (TypeError, ValueError):
            return DEFAULT_YOUNG_DAYS

    def health_check(self) -> HealthStatus:
        n = len(company_domains())
        rdap = "RDAP on" if self._rdap() else "RDAP off"
        if not n:
            return HealthStatus(ok=False, detail=f"no company domain known (Watcher legit domains, own domains): look-alikes cannot be judged; {rdap}")
        return HealthStatus(ok=True, detail=f"{n} company domains; {rdap}")

    def catalog(self, data_type: str | None = None, name: str | None = None) -> list[CatalogEntry]:
        entries = [CatalogEntry(LOOKALIKE, LOOKALIKE, ("url", "domain", "mail"), weight=DEFAULT_WEIGHT)]
        if self._rdap():
            entries.append(CatalogEntry(DOMAIN_AGE, DOMAIN_AGE, ("url", "domain"), weight=DEFAULT_WEIGHT))
        if name:
            return [e for e in entries if e.name == name]
        if data_type:
            return [e for e in entries if data_type in e.data_types]
        return entries

    def start(self, analyzer: CatalogEntry, data_type: str, value) -> StartResult | None:
        host = _host(data_type, str(value or ""))
        if not host or _skipped(host):
            return None
        if analyzer.name == LOOKALIKE:
            found = find_lookalike(host, company_domains())
            if found is None:
                return None
            return _result(data_type, "suspicious", "Lookalike", found.kind, found.company,
                           {"threat": "lookalike", "domain": host, "company_domain": found.company, "kind": found.kind})
        if analyzer.name == DOMAIN_AGE and self._rdap():
            reg = registrable(host)
            created = registration_date(reg) if reg else None
            if created is None:
                return None  # no answer is no verdict
            days = max(0, (datetime.now(timezone.utc) - created).days)
            young = days < self._young_days()
            return _result(data_type, "suspicious" if young else "info", "DomainAge", "RegisteredDaysAgo", str(days),
                           {"threat": "young domain" if young else "established domain", "domain": reg.domain,
                            "registered": created.date().isoformat(), "days": days})
        return None

    def fetch(self, job_id: str) -> FetchResult:
        return FetchResult(FETCH_GONE)  # an instant engine keeps nothing
