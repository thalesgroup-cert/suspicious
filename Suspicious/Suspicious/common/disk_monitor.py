"""Free disk space on the filesystems Suspicious runs on, and an alert before one fills.

A full disk stops MariaDB, the object store and Celery in ways that look like unrelated failures. This checks the paths
named in ``observability.disk`` (default: the logs and the case work directory the container sees) against a warning and a
critical threshold. ``/api/health/`` reports it without ever failing the probe; the beat task ``check_disk_space`` logs
each change and, when ``alert_email`` is set, mails it: on the way up (warning, critical), as a reminder while it lasts,
and once when it is back to normal.

A container sees only the filesystems mounted into it. To watch the database or the object store, mount their volumes
read-only into the Celery beat container and list them in ``paths`` (docs/operations/disk-monitoring.md).

Settings, section ``observability.disk``::

    {"paths": [{"label": "database", "path": "/watch/db"}], "warn_percent": 80, "critical_percent": 90,
     "alert_email": "soc@meridian.example", "reminder_hours": 24}
"""
from __future__ import annotations

import logging
import os
import shutil
import time

from django.core.cache import cache

from settings.config import get_section

logger = logging.getLogger("common.disk_monitor")

DEFAULT_PATHS = ({"label": "logs", "path": "/app/log"}, {"label": "case work directory", "path": "/app/case"})
DEFAULT_WARN = 80.0
DEFAULT_CRITICAL = 90.0
DEFAULT_REMINDER_HOURS = 24.0
STATE_TTL = 14 * 24 * 3600
RANK = {"ok": 0, "warn": 1, "critical": 2}


def _percent(raw, default: float) -> float:
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return default
    return value if 0 < value <= 100 else default


def settings() -> dict:
    """The monitored paths, the thresholds (critical never below warning) and where to mail, from ``observability.disk``."""
    raw = get_section("observability.disk") or {}
    paths = []
    for item in raw.get("paths") or DEFAULT_PATHS:
        if isinstance(item, str):
            item = {"label": item, "path": item}
        if isinstance(item, dict) and item.get("path"):
            paths.append({"label": str(item.get("label") or item["path"])[:60], "path": str(item["path"])})
    warn = _percent(raw.get("warn_percent"), DEFAULT_WARN)
    critical = max(_percent(raw.get("critical_percent"), DEFAULT_CRITICAL), warn)
    recipients = raw.get("alert_email") or []
    if isinstance(recipients, str):
        recipients = [r.strip() for r in recipients.split(",")]
    try:
        reminder = max(1.0, float(raw.get("reminder_hours", DEFAULT_REMINDER_HOURS)))
    except (TypeError, ValueError):
        reminder = DEFAULT_REMINDER_HOURS
    return {"paths": paths, "warn": warn, "critical": critical, "reminder_hours": reminder,
            "alert_email": [r for r in recipients if isinstance(r, str) and "@" in r]}


def level(percent: float, warn: float, critical: float) -> str:
    return "critical" if percent >= critical else "warn" if percent >= warn else "ok"


def evaluate(config: dict | None = None) -> list[dict]:
    """One row per monitored filesystem, with its use and level. A path that is not there (the default case work directory on
    a deployment that does not mount one) is left out rather than called an error, and paths on the same filesystem are one
    row (their labels joined): two directories of one disk are one disk."""
    config = config or settings()
    rows, devices = [], {}
    for item in config["paths"]:
        try:
            if not os.path.isdir(item["path"]):
                continue
            usage = shutil.disk_usage(item["path"])
        except OSError:
            continue
        try:
            device = os.stat(item["path"]).st_dev
        except OSError:
            device = None
        if device is not None and device in devices:
            devices[device]["label"] += f" and {item['label']}"
            continue
        percent = round(100.0 * usage.used / usage.total, 1) if usage.total else 0.0
        row = {"label": item["label"], "path": item["path"], "total": usage.total, "used": usage.used,
               "free": usage.free, "percent": percent, "level": level(percent, config["warn"], config["critical"])}
        rows.append(row)
        if device is not None:
            devices[device] = row
    return rows


def worst(rows: list[dict]) -> str:
    return max((r["level"] for r in rows), key=RANK.get, default="ok")


def _gib(n: int) -> str:
    return f"{n / 1024 ** 3:.1f} GiB"


def describe(row: dict) -> str:
    return f"{row['label']} ({row['path']}): {row['percent']}% used, {_gib(row['free'])} free of {_gib(row['total'])}"


def _state_key(row: dict) -> str:
    return "disk_monitor:" + row["path"]


def due_alerts(rows: list[dict], reminder_hours: float, now: float | None = None) -> list[tuple[str, dict]]:
    """The (kind, row) pairs to alert about now, and the state kept for the next run. Kinds: ``warn``, ``critical`` (the
    level went up), ``reminder`` (still at or above warning after ``reminder_hours``), ``recovered`` (back to ok)."""
    now = now or time.time()
    out = []
    for row in rows:
        key = _state_key(row)
        previous = cache.get(key) or {"level": "ok", "alerted": 0.0}
        if RANK[row["level"]] > RANK[previous["level"]]:
            out.append((row["level"], row))
            cache.set(key, {"level": row["level"], "alerted": now}, STATE_TTL)
        elif row["level"] == "ok" and previous["level"] != "ok":
            out.append(("recovered", row))
            cache.set(key, {"level": "ok", "alerted": now}, STATE_TTL)
        elif row["level"] != "ok" and now - previous["alerted"] >= reminder_hours * 3600:
            out.append(("reminder", row))
            cache.set(key, {"level": row["level"], "alerted": now}, STATE_TTL)
        elif row["level"] != previous["level"]:
            cache.set(key, {"level": row["level"], "alerted": previous["alerted"]}, STATE_TTL)  # it went down, no news
    return out


SUBJECTS = {"warn": "Disk space warning", "critical": "Disk space critical", "reminder": "Disk space still low",
            "recovered": "Disk space back to normal"}


def _mail(recipients: list[str], subject: str, lines: list[str]) -> None:
    from score_process.score_utils.send_mail.send_email_service import SendMailService
    from score_process.score_utils.send_mail.utils import load_email_config

    sender = get_section("branding").get("contact_email", "") or get_section("email.smtp").get("username", "")
    html = "<p>" + "</p><p>".join(lines) + "</p>"
    config = load_email_config()
    for recipient in recipients:
        SendMailService.send_html(config.get("smtp", {}), sender=sender, recipient=recipient, subject=subject, html=html)


def run() -> dict:
    """One beat tick: log every path that is not ok, mail what changed. Never raises."""
    config = settings()
    rows = evaluate(config)
    for row in rows:
        if row["level"] != "ok":
            logger.log(logging.ERROR if row["level"] == "critical" else logging.WARNING, "disk %s: %s", row["level"], describe(row))
    alerts = due_alerts(rows, config["reminder_hours"])
    sent = 0
    if alerts and config["alert_email"]:
        worst_kind = max((k for k, _ in alerts), key=lambda k: {"recovered": 0, "reminder": 1, "warn": 2, "critical": 3}[k])
        subject = f"[Suspicious] {SUBJECTS[worst_kind]}"
        lines = [f"{SUBJECTS[kind]}: {describe(row)}." for kind, row in alerts]
        lines.append(f"Thresholds: warning at {config['warn']:g}%, critical at {config['critical']:g}%.")
        try:
            _mail(config["alert_email"], subject, lines)
            sent = len(config["alert_email"])
        except Exception as exc:  # noqa: BLE001 -- an alert that cannot be sent is logged, the check goes on
            logger.error("disk alert mail not sent: %s", type(exc).__name__)
    return {"paths": len(rows), "worst": worst(rows), "alerts": [(k, r["path"]) for k, r in alerts], "mails": sent}
