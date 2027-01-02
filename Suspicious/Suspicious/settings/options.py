"""The analysis options a CERT or Admin user changes on the Settings page, and what each one accepts.

A saved option is a RuntimeConfig row under its exact dotted key, which get_config reads first.
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any

from suspicious._config_common import settings_get

URLS, VOLUME, RECHECKS, MAIL = "URL analysis", "Analysis volume", "Re-checks", "Mail trust and detection"
REUSE_TYPES = ("url", "domain", "ip", "hash")
MAX_REUSE_HOURS = 8760
MAX_STAGES = 5
MAX_ENTRIES, MAX_ENTRY_LENGTH = 200, 253


@dataclass(frozen=True)
class Option:
    key: str
    group: str
    label: str
    help: str
    kind: str  # bool, int, number, choice, list, numbers, hours
    default: Any  # what the code does when nothing sets the key
    minimum: float | None = None
    maximum: float | None = None
    choices: tuple[str, ...] = ()
    confirm: tuple[str, ...] = ()  # values that need a confirmation before saving


_HOSTS = ("url_analysis.shortener_domains", "url_analysis.suspicious_tlds")  # lowercased, no leading dot

OPTIONS: dict[str, Option] = {o.key: o for o in (
    Option("url_analysis.enabled", URLS, "Group similar links",
           "Analyze one link of each group of near-identical links in a submission, within the limit per domain.",
           "bool", False),
    Option("url_analysis.max_per_domain", URLS, "Links analyzed per domain",
           "When grouping is on, the most links analyzed for one domain in one submission.",
           "int", 5, minimum=1, maximum=100),
    Option("url_analysis.shortener_domains", URLS, "Link shorteners",
           "With grouping on, links on these domains are kept first within the limit per domain. "
           "An empty list means the built-in list.", "list", []),
    Option("url_analysis.suspicious_tlds", URLS, "Suspicious domain endings",
           "With grouping on, links with these endings (the last part, such as zip) are kept first. "
           "An empty list means the built-in list.", "list", []),
    Option("analysis.reuse_hours", VOLUME, "Reuse results for (hours)",
           "A finished analysis of the same value is reused for this long instead of started again. 0 turns it off. "
           "A site that turns bad inside the window is missed until it ends.",
           "hours", dict.fromkeys(REUSE_TYPES, 0), minimum=0, maximum=MAX_REUSE_HOURS),
    Option("derived_observables.enabled", VOLUME, "Analyze observables found in results",
           "Addresses, domains and links found by an analyzer are analyzed too.", "bool", True),
    Option("uploads.retention_days", VOLUME, "Keep uploads (days)",
           "Older uploaded files and mails are deleted from the server each night, for good. Their cases keep their "
           "verdict, but a case whose file is gone cannot be analyzed again. 0 keeps every upload.",
           "int", 30, minimum=0, maximum=3650),
    Option("scoring.recheck_mode", RECHECKS, "Verdict re-checks",
           "Analyze closed cases again later. Log records what would change; enforce raises verdicts, never lowers "
           "them. Applies to cases closed after the change.",
           "choice", "off", choices=("off", "log", "enforce"), confirm=("enforce",)),
    Option("scoring.recheck_stages_hours", RECHECKS, "Re-check after (hours)",
           "Up to five delays after a case closes, for example 1, 24, 72. Applies to cases closed after the change.",
           "numbers", [1, 24, 72], maximum=8760),
    Option("scoring.recheck_daily_cap", RECHECKS, "Re-check analyzer jobs per day",
           "The most analyzer jobs re-checks start in 24 hours. A case with many links uses many.", "int", 2000, minimum=0, maximum=1_000_000),
    Option("scoring.ai_recovery_mode", RECHECKS, "AI recovery",
           "Ask the mail AI again for cases that finished without its answer. Log only records them.",
           "choice", "off", choices=("off", "log", "on"), confirm=("on",)),
    Option("scoring.ai_recovery_days", RECHECKS, "AI recovery window (days)",
           "How far back AI recovery looks.", "number", 3, minimum=0, maximum=3650),
    Option("scoring.trusted_authserv_ids", MAIL, "Trusted mail servers",
           "Names of your own mail gateways, as written in Authentication-Results. Their DMARC result is believed: it "
           "can let the allow list overrule the mail AI, and lets the workflow call a mail Safe. Add a gateway only if "
           "it removes incoming headers that carry its name.",
           "list", []),
    Option("scoring.young_domain_clean_is_unknown", MAIL, "New domain with no detections is unknown",
           "A recently registered domain that no analyzer flags counts as unknown, not as clean.", "bool", True),
    Option("ioc.extractor", MAIL, "Indicator extractor",
           "Which extractor reads indicators from mails. record keeps the old one for analysis and only saves what "
           "the new one finds, for review on the case page.", "choice", "old", choices=("old", "record", "new")),
    Option("workflows.mode.mail", MAIL, "Mail workflow comparison",
           "Run the analysis workflow beside the verdict and record the difference. The verdict does not change.",
           "choice", "off", choices=("off", "compare")),
    Option("workflows.retention_days", MAIL, "Keep workflow runs (days)",
           "Older workflow runs are deleted each month. 0 keeps every run.", "int", 180, minimum=0, maximum=3650),
    Option("workflows.yara.shipped_rules", MAIL, "Use the shipped YARA rules",
           "Run the rules delivered with Suspicious in the workflow YARA block, as well as your own.", "bool", True),
)}


def default_of(option: Option) -> Any:
    """What applies without a saved value: settings.json or the shipped defaults, else the code default."""
    value = settings_get(option.key, option.default)
    return option.default if value is None else value


def _number(option: Option, value: Any, whole: bool) -> float:
    ok = type(value) is int or (not whole and type(value) is float and math.isfinite(value))  # bool is not a number
    if not ok:
        raise ValueError("Enter a whole number." if whole else "Enter a number.")
    if option.minimum is not None and value < option.minimum:
        raise ValueError(f"At least {option.minimum:g}.")
    if option.maximum is not None and value > option.maximum:
        raise ValueError(f"At most {option.maximum:g}.")
    return value


def _entries(option: Option, value: Any) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ValueError("Enter one value per line.")
    out: list[str] = []
    for entry in (v.strip() for v in value):
        if option.key in _HOSTS:
            entry = entry.lower().lstrip(".")
        if not entry or entry in out:
            continue
        if len(entry) > MAX_ENTRY_LENGTH or len(entry.split()) > 1:
            raise ValueError(f"Each value is one name, without spaces, of at most {MAX_ENTRY_LENGTH} characters.")
        if option.key == "url_analysis.suspicious_tlds" and "." in entry:
            raise ValueError("Each ending is the last part only, such as uk.")
        out.append(entry)
    if len(out) > MAX_ENTRIES:
        raise ValueError(f"At most {MAX_ENTRIES} values.")
    return out


def clean(option: Option, value: Any) -> Any:
    """``value`` as it is stored. ValueError carries a message for the person who typed it."""
    if option.kind == "bool":
        if type(value) is not bool:
            raise ValueError("Choose on or off.")
        return value
    if option.kind in ("int", "number"):
        return _number(option, value, whole=option.kind == "int")
    if option.kind == "choice":
        if value not in option.choices:
            raise ValueError(f"Choose one of: {', '.join(option.choices)}.")
        return value
    if option.kind == "list":
        return _entries(option, value)
    if option.kind == "numbers":
        if not isinstance(value, list) or not 1 <= len(value) <= MAX_STAGES:
            raise ValueError(f"Enter 1 to {MAX_STAGES} numbers.")
        if any(_number(option, v, whole=False) <= 0 for v in value):
            raise ValueError("Each number is above 0.")
        return value
    if not isinstance(value, dict) or set(value) - set(REUSE_TYPES):  # hours
        raise ValueError(f"Give hours for {', '.join(REUSE_TYPES)}.")
    return {t: _number(option, value.get(t, 0), whole=True) for t in REUSE_TYPES}
