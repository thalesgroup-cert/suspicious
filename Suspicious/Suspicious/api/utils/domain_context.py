"""The "About this domain" panel of a submission: what Watcher knows about the domains of its links.

Shown only while both the ``watcher`` and the ``watcher_context`` connectors are enabled, and only for domains Watcher knows.
Everyone who can open the submission gets plain sentences. An analyst (``has_elevated_view``) also gets the details: the rating,
the registrar and dates, takedown and UDRP state, what a look-alike imitates. A reporter never sees those.
"""
from __future__ import annotations

from api.utils.ai_assessment import viewer_is_elevated
from connectors.delivery import get_state
from connectors.registry import registry

REQUIRED = ("watcher", "watcher_context")
HARMFUL_FROM = 3  # Watcher's ratings 3 to 6 say the domain is likely harmful or malicious


def enabled() -> bool:
    names = registry.names()
    return all(name in names and get_state(name).enabled for name in REQUIRED)


def sentence(fact: dict) -> str:
    """One plain sentence for a person who only needs to be informed."""
    kind = fact["kind"]
    if kind == "legitimate":
        return "This is one of our organisation's own domains."
    if kind == "detection":
        return "This domain looks like one of ours. Our security monitoring has flagged it as a possible imitation."
    rating = fact.get("rating")
    if rating is None:
        return "Our security team monitors this domain."
    if rating >= HARMFUL_FROM:
        return "Our security team has flagged this domain as suspicious."
    return "Our security team is keeping an eye on this domain."


def _host_of(address: str) -> str:
    from connectors.contrib.domain_intel.connector import _host

    return _host("url", address)


def domain_context_for(case, request, url_artifacts: list[dict]) -> dict:
    """``{"enabled", "elevated", "domains": [{"domain", "url_ids", "lines", "details"?}]}``."""
    if not enabled():
        return {"enabled": False, "elevated": False, "domains": []}
    from connectors.contrib.watcher_context.connector import facts_for

    elevated = viewer_is_elevated(case, request)
    by_host: dict[str, list[int]] = {}
    for entry in url_artifacts:
        host = _host_of(entry.get("address") or "")
        if host:
            by_host.setdefault(host, []).append(entry["id"])
    domains = []
    for host, url_ids in by_host.items():
        facts = facts_for(host)
        if not facts:
            continue
        row = {"domain": host, "url_ids": url_ids, "lines": [sentence(f) for f in facts]}
        if elevated:
            row["details"] = facts
        domains.append(row)
    return {"enabled": True, "elevated": elevated, "domains": domains}
