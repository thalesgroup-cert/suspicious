"""One search of the primary MISP for a mail's values. It reads only, and keeps no name, comment or tag."""
from __future__ import annotations

import re
import time

import requests

from settings.allow_lists import normalise_ip

TIMEOUT = 10  # seconds. ponytail: per read, not for the whole answer; the task's own time limit bounds the rest
LIMIT = 1000  # attributes of one answer
OLD = 365 * 86400
# the events Suspicious creates itself (misp/events.py, misp/utils.py): what it pushed is not another source
_OWN = re.compile(r"(?:Email Analysis - Case \d+|MalSpam cases - \w+ \d{4})")


class Refused(Exception):
    """MISP answered, but not with a search result."""


def key(value: str) -> str:
    """The form a value is found under: lower case, an IPv6 address in the short form MISP stores."""
    return normalise_ip(value).lower()


def lookup(values: list[str], config: dict) -> tuple[dict[str, list[tuple[str, bool]]], bool]:
    """Each asked value (as ``key`` gives it) that another source flagged, with (event number, not updated for a year) pairs,
    and whether the answer may miss some: it was cut, or it holds a row that cannot be judged."""
    answer = requests.post(
        config["url"].rstrip("/") + "/attributes/restSearch",
        # warninglisted rows are dropped here: with enforceWarninglist MISP cuts at the limit first, then drops them,
        # so a cut answer would look whole
        json={"returnFormat": "json", "value": [normalise_ip(v) for v in values], "to_ids": 1, "includeWarninglistHits": True, "limit": LIMIT},
        headers={"Authorization": config["api_key"], "Accept": "application/json"},
        timeout=TIMEOUT, verify=bool(config.get("ssl_verify", True)),
        allow_redirects=False,  # the key goes to the configured address only
    )
    if answer.status_code != 200:
        raise Refused(answer.status_code)
    attributes = answer.json()["response"]["Attribute"]
    asked = {key(v) for v in values}
    found: dict[str, list[tuple[str, bool]]] = {}
    incomplete = len(attributes) >= LIMIT
    for attribute in attributes:
        name = str((attribute.get("Event") or {}).get("info", "")).strip()
        if _OWN.fullmatch(name) or attribute.get("warnings"):
            continue
        whole = str(attribute["value"])
        matched = asked & {key(p) for p in (whole, *whole.split("|"))}  # "filename|sha256" matches on either side
        if not name or not matched:  # without its event's name it may be one of ours
            incomplete = True
            continue
        old = time.time() - int(attribute.get("timestamp") or 0) > OLD
        for value in matched:
            found.setdefault(value, []).append((str(int(attribute["event_id"])), old))
    return found, incomplete
