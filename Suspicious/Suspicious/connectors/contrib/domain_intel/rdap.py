"""Registration date of a domain from RDAP, the registries' own protocol. Optional and off by default: it sends the analysed
domain (nothing else) to the registry that holds it. The IANA bootstrap file says which server that is."""
from __future__ import annotations

import ipaddress
import logging
from datetime import datetime, timezone
from urllib.parse import urlsplit

from django.core.cache import cache

from common.http_client import make_session

from .names import Registrable

logger = logging.getLogger("connectors.contrib.domain_intel")

BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
BOOTSTRAP_TTL = 24 * 3600
ANSWER_TTL = 24 * 3600
MISS_TTL = 3600  # an unanswered or unusable lookup is not retried for each URL of the same case
MAX_BODY = 512 * 1024


def _safe_base(url: str) -> bool:
    """Only an https server named by host: never an address literal, a local name or a plain-http server."""
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if parts.scheme != "https" or not host or host == "localhost" or host.endswith((".local", ".internal")):
        return False
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        return True


def _servers(session) -> dict[str, str]:
    cached = cache.get("domain_intel:rdap_bootstrap")
    if cached is not None:
        return cached
    servers: dict[str, str] = {}
    resp = session.get(BOOTSTRAP_URL, timeout=(3, 5))
    resp.raise_for_status()
    for entry in resp.json().get("services", []):
        tlds, urls = entry[0], entry[1]
        base = next((u for u in urls if u.startswith("https://") and _safe_base(u)), None)
        if base:
            for tld in tlds:
                servers[tld.lower()] = base if base.endswith("/") else base + "/"
    cache.set("domain_intel:rdap_bootstrap", servers, BOOTSTRAP_TTL)
    return servers


def registration_date(domain: Registrable) -> datetime | None:
    """When the registered domain was created, or None when the registry has no RDAP, does not answer, or gives no
    registration event. Never raises."""
    if not domain.suffix:
        return None
    key = f"domain_intel:rdap:{domain.domain}"
    hit = cache.get(key)
    if hit is not None:
        return None if hit == "none" else datetime.fromisoformat(hit)
    created = None
    try:
        with make_session(3, 5) as session:
            session.trust_env = True  # the egress proxy of the deployment, if any, applies like any outbound call
            base = _servers(session).get(domain.suffix.rsplit(".", 1)[-1].lower())
            if base:
                resp = session.get(f"{base}domain/{domain.domain}", headers={"Accept": "application/rdap+json"}, timeout=(3, 5))
                if resp.status_code == 200 and len(resp.content) <= MAX_BODY:
                    for event in resp.json().get("events", []):
                        if event.get("eventAction") == "registration" and event.get("eventDate"):
                            created = datetime.fromisoformat(event["eventDate"].replace("Z", "+00:00"))
                            if created.tzinfo is None:
                                created = created.replace(tzinfo=timezone.utc)
                            break
    except Exception as exc:  # noqa: BLE001 -- a registry that is down or odd is "no data", never an analysis failure
        logger.info("RDAP lookup skipped: %s", type(exc).__name__)
    cache.set(key, created.isoformat() if created else "none", ANSWER_TTL if created else MISS_TTL)
    return created
