"""The look-alike domains Watcher has found and a person has judged: its ``confirmed`` and ``suspected`` detections.

Kept in the cache for an hour and refreshed at every sync (no table). Only these two statuses are fetched: Watcher builds the
whole list again for each page it serves, and its ``pending`` certificate-stream detections can number in the tens of
thousands. A domain Watcher marked ``false_positive`` or ``resolved``, or (Watcher 4) one that is now a legitimate domain, is deliberately not kept.
"""
from __future__ import annotations

from django.core.cache import cache

CACHE_KEY = "watcher:threats"
TTL = 3600
STATUSES = ("confirmed", "suspected")


def store(rows: list) -> int:
    kept = {}
    for row in rows:
        if not isinstance(row, dict) or row.get("status") not in STATUSES:
            continue
        if row.get("legitimate") is True:
            continue  # Watcher 4 says the organisation has since adopted this domain; Watcher 3.8 does not send the flag
        name = str(row.get("domain_name") or "").strip().lower().rstrip(".")
        if name:
            kept[name] = {
                "status": row["status"],
                "source": row.get("source") or "",
                "corporate": row.get("corporate_dns") or row.get("corporate_keyword") or "",
            }
    cache.set(CACHE_KEY, kept, TTL)
    return len(kept)


def detection(domain: str) -> dict | None:
    """The kept detection of a domain (status, source, what it imitates), or None."""
    return (cache.get(CACHE_KEY) or {}).get((domain or "").strip().lower().rstrip("."))
