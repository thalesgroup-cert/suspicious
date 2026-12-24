"""One search of the primary MISP for a mail's values. It reads only, and keeps no name, comment or tag."""
from __future__ import annotations

import re
import time

import requests

TIMEOUT = 10  # seconds. ponytail: per read, not for the whole answer; the task's own time limit bounds the rest
LIMIT = 1000  # attributes of one answer
OLD = 365 * 86400
# the events Suspicious creates itself (misp/events.py, misp/utils.py): what it pushed is not another source
_OWN = re.compile(r"(?:Email Analysis - Case \d+|MalSpam cases - \w+ \d{4})")


class Refused(Exception):
    """MISP answered, but not with a search result."""


def lookup(values: list[str], config: dict) -> tuple[dict[str, list[tuple[str, bool]]], bool]:
    """Each asked value (lower case) that another source flagged, with (event number, not updated for a year) pairs,
    and whether the answer may miss some: it was cut, or it holds a match that is none of the values."""
    answer = requests.post(
        config["url"].rstrip("/") + "/attributes/restSearch",
        json={"returnFormat": "json", "value": values, "to_ids": 1, "enforceWarninglist": True, "limit": LIMIT},
        headers={"Authorization": config["api_key"], "Accept": "application/json"},
        timeout=TIMEOUT, verify=bool(config.get("ssl_verify", False)),
        allow_redirects=False,  # the key goes to the configured address only
    )
    if answer.status_code != 200:
        raise Refused(answer.status_code)
    attributes = answer.json()["response"]["Attribute"]
    asked = {v.lower() for v in values}
    found: dict[str, list[tuple[str, bool]]] = {}
    incomplete = len(attributes) >= LIMIT
    for attribute in attributes:
        event = attribute.get("Event") or {}
        if _OWN.fullmatch(str(event.get("info", "")).strip()):
            continue
        whole = str(attribute["value"]).lower()
        matched = asked & {whole, *whole.split("|")}  # "filename|sha256" matches on either side
        if not matched:
            incomplete = True
        old = time.time() - int(attribute.get("timestamp") or 0) > OLD
        for value in matched:
            found.setdefault(value, []).append((str(int(attribute["event_id"])), old))
    return found, incomplete
