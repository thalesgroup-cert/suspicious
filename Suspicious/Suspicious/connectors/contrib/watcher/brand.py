"""The organisation's own names as Watcher holds them: the corporate keywords and the corporate domains it watches.

Kept in the cache for an hour and refreshed at every sync, so no table and no migration. When the cache is empty (before the
first sync, or after a flush) the answer is empty and the checks that use it fall back to the company domains alone.
"""
from __future__ import annotations

import re

from django.core.cache import cache

CACHE_KEY = "watcher:brand"
TTL = 3600
MIN_KEYWORD = 5  # a shorter name ("ibm") sits inside too many other words
_KEYWORD = re.compile(r"[a-z0-9][a-z0-9-]*")


def _keyword(value) -> str:
    text = str(value or "").strip().lower()
    return text if len(text) >= MIN_KEYWORD and _KEYWORD.fullmatch(text) else ""


def store(keyword_rows: list, dns_rows: list) -> tuple[int, int]:
    """Keep the keywords (``name``) and corporate domains (``domain_name``) of Watcher's two lists."""
    from connectors.contrib.domain_intel.names import registrable

    from .sync import extract_domain_value

    keywords = sorted({k for k in (_keyword(r.get("name")) for r in keyword_rows if isinstance(r, dict)) if k})
    hosts = (extract_domain_value(str(r.get("domain_name") or "")) for r in dns_rows if isinstance(r, dict))
    domains = sorted({reg.domain for reg in (registrable(h) for h in hosts if h) if reg})
    cache.set(CACHE_KEY, {"keywords": keywords, "domains": domains}, TTL)
    return len(keywords), len(domains)


def watcher_brand() -> tuple[frozenset[str], frozenset[str]]:
    """(keywords, corporate domains) from the last sync; empty when there is none."""
    cached = cache.get(CACHE_KEY) or {}
    return frozenset(cached.get("keywords") or ()), frozenset(cached.get("domains") or ())
