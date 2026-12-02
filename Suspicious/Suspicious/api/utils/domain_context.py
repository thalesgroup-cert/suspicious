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


def _case_hosts(case, url_artifacts: list[dict]) -> dict[str, list[dict]]:
    """Every host the case touches, with where it came from: a link, a domain found in the mail, or the sender's address."""
    from email.utils import parseaddr

    hosts: dict[str, list[dict]] = {}

    def add(host: str, kind: str, value: str, **extra):
        host = (host or "").strip().lower().rstrip(".")
        if host:
            hosts.setdefault(host, []).append({"kind": kind, "value": value, **extra})

    for entry in url_artifacts:
        add(_host_of(entry.get("address") or ""), "url", entry.get("address") or "", url_id=entry["id"])
    mail = getattr(getattr(case, "fileOrMail", None), "mail", None) if case.fileOrMail_id else None
    if mail is not None:
        address = parseaddr(mail.mail_from or "")[1]
        if "@" in address:
            add(address.rsplit("@", 1)[1], "sender", address)
        for artifact in mail.mail_artifacts.all():
            artifact_domain = getattr(artifact, "artifactIsDomain", None)
            domain = getattr(artifact_domain, "domain", None) if artifact_domain is not None else None
            if domain is not None:
                add(domain.value, "domain", domain.value)
    return hosts


def domain_context_for(case, request, url_artifacts: list[dict]) -> dict:
    """``{"enabled", "elevated", "domains", "indicators"}``.

    ``domains``: one entry per host of a link (``url_ids`` ties it to the URL groups). ``indicators``: one entry per host of
    anything in the case (link, domain, sender) with the sources that point at it, for the Watcher tab.
    Each carries ``lines`` (plain sentences) and, for an analyst only, ``details``."""
    if not enabled():
        return {"enabled": False, "elevated": False, "domains": [], "indicators": []}
    from connectors.contrib.watcher_context.connector import facts_for

    elevated = viewer_is_elevated(case, request)
    domains, indicators = [], []
    for host, sources in _case_hosts(case, url_artifacts).items():
        facts = facts_for(host)
        if not facts:
            continue
        lines = [sentence(f) for f in facts]
        url_ids = [src["url_id"] for src in sources if src["kind"] == "url"]
        if url_ids:
            row = {"domain": host, "url_ids": url_ids, "lines": lines}
            if elevated:
                row["details"] = facts
            domains.append(row)
        indicator = {"domain": host, "sources": [{"kind": s_["kind"], "value": s_["value"]} for s_ in sources], "lines": lines}
        if elevated:
            indicator["details"] = facts
        indicators.append(indicator)
    return {"enabled": True, "elevated": elevated, "domains": domains, "indicators": indicators}
