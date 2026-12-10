import requests
import pybreaker
from common.http_client import make_session, get_breaker, RETRY
from datetime import datetime
from secrets import token_hex
import logging
import os


def _thehive_config() -> dict:
    from settings.config import get_section
    return get_section("integrations.thehive")


def _certificate_path():
    return _thehive_config().get("certificate_path") or True


proxies = {
    "http": None,
    "https": None,
}

logger = logging.getLogger(__name__)
update_cases_logger = logging.getLogger("tasp.cron.update_ongoing_case_jobs")

_session = make_session()
_thehive_breaker = get_breaker("thehive")


@RETRY
def _thehive_request(method: str, url: str, **kwargs) -> requests.Response:
    """Execute a TheHive HTTP request with timeout, retry, and circuit breaker.

    Calls response.raise_for_status() so callers get HTTPError on non-2xx.
    CircuitBreakerError is NOT retried by RETRY — it propagates immediately.
    """
    with _thehive_breaker.calling():
        response = _session.request(method, url, **kwargs)
        response.raise_for_status()
        return response


def generate_ref() -> str:
    return datetime.now().strftime("%y%m%d") + "-" + str(token_hex(3))[:5]


_THEHIVE_DATATYPE = {"ip": "ip", "url": "url", "domain": "domain", "hash": "hash", "file": "file", "mail": "mail"}

# TheHive alert severity: 1=Low 2=Medium 3=High 4=Critical.
THEHIVE_SEVERITY = {"Safe": 1, "Inconclusive": 2, "Suspicious": 3, "Dangerous": 4}

# persisted observable ioc_level (score_process.scoring.bands) -> ticket verdict word.
_IOC_LEVEL_TO_VERDICT = {
    "malicious": "malicious", "critical": "malicious",
    "suspicious": "suspicious",
    "safe": "safe", "SAFE-ALLOW_LISTED": "safe",
    "info": "inconclusive",
}


def ioc_level_to_verdict(level) -> str:
    """Ticket verdict word (malicious / suspicious / safe / inconclusive) for a
    persisted observable ``ioc_level``."""
    return _IOC_LEVEL_TO_VERDICT.get(level, "inconclusive")


def _case_observables(case):
    """(inst, data_type, value) for every distinct IOC-road observable of a case
    (mail/file/observable-group alike), skipping targets with no printable value."""
    from cortex_job.cortex_utils.case_targets import collect_case_targets
    for inst, data_type in collect_case_targets(case):
        value = getattr(inst, "address", None) or getattr(inst, "value", None)
        if value:
            yield inst, data_type, value


def build_group_observables(case):
    return [
        {
            "dataType": _THEHIVE_DATATYPE.get(data_type, "other"),
            "data": value,
            "message": f"Suspicious IOC-road observable ({data_type})",
            "tags": [f"suspicious:case:{case.id}"],
        }
        for inst, data_type, value in _case_observables(case)
    ]


def ticket_observables(case):
    """Case observables plus the per-IOC categorical verdict the scoring pass
    already persisted on each row — for the SOAR ticket payload."""
    return [
        {
            "dataType": _THEHIVE_DATATYPE.get(data_type, "other"),
            "data": value,
            "verdict": ioc_level_to_verdict(getattr(inst, "ioc_level", "info")),
            "score": getattr(inst, "ioc_score", None),
            "confidence": getattr(inst, "ioc_confidence", None),
            "tags": [f"suspicious:case:{case.id}"],
            "message": f"Suspicious IOC-road observable ({data_type})",
        }
        for inst, data_type, value in _case_observables(case)
    ]


class TheHivePushError(Exception):
    """A user-triggered TheHive push could not complete."""


def _ticket_description(case, ticket, pushed_by=None) -> str:
    v = ticket["verdict"]
    s = ticket["analyzer_summary"]
    by = ", ".join(f"{k}: {n}" for k, n in s["by_verdict"].items()) or "no verdicts"
    lines = [
        f"**Verdict:** {v['result']} (score {v['score']}, confidence {v['confidence']})",
        f"**Classification:** {v['ai_classification']}",
        *([f"**Threat:** {ticket['threat_classification']['label']}"] if ticket.get("threat_classification") else []),
        *([f"**Analyzers failed:** {', '.join(sorted({f['analyzer'] for f in ticket['analysis_health']['failures']}))}"]
          if (ticket.get("analysis_health") or {}).get("failed") else []),
        "",
        "**Why:**",
        *([f"- {r}" for r in v["rationale"]] or ["- (no rationale recorded)"]),
        "",
        f"**Analyzers:** {s['total_reports']} report(s) — {by}",
        f"Ran: {', '.join(s['analyzers']) or '—'}",
        "",
        f"**Recommended action:** {ticket['recommended_action']}",
        "",
        "—",
        f"Suspicious case #{case.id}",
        *([f"**Pushed by:** {pushed_by}"] if pushed_by else []),
    ]
    return "\n".join(lines)


def _ticket_alert_observables(ticket) -> list:
    """TheHive-shaped observables from a ticket payload, folding each row's
    per-IOC verdict into the message + a tag."""
    out = []
    for o in ticket["observables"]:
        out.append({
            "dataType": o["dataType"],
            "data": o["data"],
            "message": f"{o['message']} — verdict: {o['verdict']}",
            "tags": list(o.get("tags") or []) + [f"suspicious:verdict:{o['verdict']}"],
        })
    return out


# The verdict words push_ticket tags an alert with: the lower-cased case_handler.Result values (a test keeps this in step).
RESULT_TAGS = frozenset({"safe", "inconclusive", "unchallenged", "allowlisted", "failure", "suspicious", "dangerous"})


def _is_ours(tag: str) -> bool:
    """A tag Suspicious writes on a pushed alert: ``suspicious``, anything under ``suspicious:`` (the case, the pusher) and the
    verdict word. A tag an analyst added (or the challenge flow's ``challenge`` and ``mail``) is not ours and is never removed.
    An analyst's own tag that happens to be a bare verdict word is treated as ours."""
    return tag == "suspicious" or tag.startswith("suspicious:") or tag in RESULT_TAGS


def get_alert_tags(alert_id, thehive_url, api_key):
    """The tags an alert has now, or None when they cannot be read (TheHive down, breaker open, an answer without tags)."""
    headers = {"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"}
    try:
        data = _thehive_request("GET", f"{thehive_url}/api/v1/alert/{alert_id}", headers=headers, verify=_certificate_path()).json()
    except pybreaker.CircuitBreakerError as e:
        update_cases_logger.warning("[breaker:thehive] open: get_alert_tags skipped: %s", e)
        return None
    except (requests.exceptions.RequestException, OSError, ValueError) as e:  # OSError: no CA bundle at the configured path
        update_cases_logger.warning("Could not read the tags of alert %s: %s", alert_id, e)
        return None
    tags = data.get("tags") if isinstance(data, dict) else None
    return [t for t in tags if isinstance(t, str)] if isinstance(tags, list) else None


def merge_tags(existing, ours):
    """The tags to write on an update: everything on the alert that is not ours, then ours. None when the current tags are
    unknown, because writing a list TheHive replaces without knowing what it holds is how tags were lost."""
    if existing is None:
        return None
    kept = [t for t in existing if not _is_ours(t)]
    return kept + [t for t in ours if t not in kept]


def update_alert(alert_id, fields, thehive_url, api_key):
    """PATCH an existing alert's fields (title/description/severity/tags)."""
    headers = {"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"}
    url = f"{thehive_url}/api/v1/alert/{alert_id}"
    try:
        _thehive_request("PATCH", url, headers=headers, json=fields, verify=_certificate_path())
    except pybreaker.CircuitBreakerError as e:
        update_cases_logger.warning("[breaker:thehive] open — update_alert skipped: %s", e)
        raise TheHivePushError("TheHive circuit breaker open") from e
    except requests.exceptions.RequestException as e:
        raise TheHivePushError(f"could not update alert {alert_id}: {e}") from e


def push_ticket(case, ticket, *, url, key, pushed_by=None) -> dict:
    """Create or update a TheHive alert from a ticket payload. Reuses
    ``case.thehive_alert_id`` when set (update), else creates and records it.
    ``pushed_by`` (a username) is stamped in the description and as a tag; an
    update overwrites it with the latest pusher (the audit log keeps the history).
    Returns {"status": "created"|"updated", "alert_id", "alert_url"}."""
    fields = {
        "title": ticket["title"],
        "description": _ticket_description(case, ticket, pushed_by),
        "severity": ticket["verdict"]["severity"],
        "tags": ["suspicious", f"suspicious:case:{case.id}",
                 ticket["verdict"]["result"].lower(),
                 *([f"suspicious:pushed-by:{pushed_by}"] if pushed_by else [])],
    }
    observables = _ticket_alert_observables(ticket)
    existing = (case.thehive_alert_id or "").strip()

    if existing:
        # TheHive replaces the tag list it is sent. Merge into what the alert has, so an analyst's tags (and the challenge flow's)
        # survive; if the tags cannot be read, leave them alone rather than overwrite them.
        merged = merge_tags(get_alert_tags(existing, url, key), fields["tags"])
        update = {k: v for k, v in fields.items() if k != "tags"}
        if merged is None:
            update_cases_logger.warning("Alert %s updated without touching its tags: they could not be read.", existing)
        else:
            update["tags"] = merged
        update_alert(existing, update, url, key)
        add_observables_to_item("alert", existing, observables, url, key)
        alert_id, action = existing, "updated"
    else:
        alert = create_new_alert(
            f"suspicious-case-{case.id}", fields["title"], fields["description"],
            fields["severity"], 2, 2, "Suspicious", url, key, fields["tags"],
        )
        alert_id = (alert or {}).get("_id")
        if not alert_id:
            raise TheHivePushError("TheHive did not return an alert id")
        add_observables_to_item("alert", alert_id, observables, url, key)
        case.thehive_alert_id = alert_id
        case.save(update_fields=["thehive_alert_id"])
        action = "created"

    return {
        "status": action,
        "alert_id": alert_id,
        "alert_url": f"{url.rstrip('/')}/alerts/{alert_id}/details",
    }


def create_new_alert(ticket_id, title, description, severity, tlp, pap, app_name, thehive_url, api_key, tags=None):
    if ticket_id is None:
        ticket_id = generate_ref()

    try:
        severity = int(severity)
    except (ValueError, TypeError):
        severity = 1

    if tags is None:
        tags = ["suspicious"]

    alert_data = {
        "title": title,
        "description": description,
        "severity": severity,
        "tlp": tlp,
        "pap": pap,
        "type": app_name,
        "source": "suspicious",
        "sourceRef": ticket_id,
        "tags": tags,
        "customFields": {"tha-id": ticket_id},
    }

    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {api_key}",
    }

    url = f"{thehive_url}/api/v1/alert"
    try:
        response = _thehive_request("POST", url, headers=headers, json=alert_data, verify=_certificate_path())
        return response.json()
    except pybreaker.CircuitBreakerError as e:
        update_cases_logger.warning("[breaker:thehive] open — create_new_alert skipped: %s", e)
    except requests.exceptions.HTTPError as e:
        error_msg = f"HTTP Error creating alert: {e}"
        if e.response is not None and e.response.text:
            error_msg += f"\nResponse: {e.response.text}"
        update_cases_logger.error(error_msg)
    except ValueError as e:
        update_cases_logger.error(f"Error parsing response: {e}")
    except Exception as e:
        update_cases_logger.error(f"Error creating alert: {e}")

    return None


def build_mail_attachments_paths(headers, eml, txt, html, suspicious_case_id):
    attachments = []
    os.makedirs("/tmp/attachments", exist_ok=True)

    for ext, content in [("headers", headers), ("eml", eml), ("txt", txt), ("html", html)]:
        if content:
            path = f"/tmp/attachments/{suspicious_case_id}.{ext}"
            with open(path, "w") as f:
                f.write(content)
            attachments.append(path)

    return attachments


def get_item_from_id(item_id, thehive_url, api_key):
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {api_key}",
    }

    for item_type in ["case", "alert"]:
        url = f"{thehive_url}/api/v1/{item_type}/{item_id}"
        try:
            response = _thehive_request("GET", url, headers=headers, verify=_certificate_path())
            return item_type, response.json()
        except pybreaker.CircuitBreakerError as e:
            update_cases_logger.warning("[breaker:thehive] open — get_item_from_id skipped: %s", e)
            return None, None
        except requests.exceptions.HTTPError:
            continue
        except requests.exceptions.RequestException as e:
            update_cases_logger.error(f"Error retrieving {item_type} with ID {item_id}: {e}")

    return None, None


def add_observables_to_item(item_type, item_id, observable_data, thehive_url, api_key):
    if item_type not in ("alert", "case"):
        update_cases_logger.error(f"add_observables_to_item: invalid item_type {item_type!r}, skipping")
        return

    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {api_key}",
    }
    url = f"{thehive_url}/api/v1/{item_type}/{item_id}/observable"

    for observable in observable_data:
        try:
            _thehive_request("POST", url, headers=headers, json=observable, verify=_certificate_path())
        except pybreaker.CircuitBreakerError as e:
            update_cases_logger.warning("[breaker:thehive] open — add_observables_to_item skipped: %s", e)
            return
        except requests.exceptions.RequestException as e:
            update_cases_logger.error(f"Error adding observable {observable.get('data')}: {e}")


def add_attachments_to_item(item_type, item_id, attachment_paths, thehive_url, api_key):
    if item_type not in ("alert", "case"):
        update_cases_logger.error(f"add_attachments_to_item: invalid item_type {item_type!r}, skipping")
        return

    headers = {"Authorization": f"Bearer {api_key}"}
    url = f"{thehive_url}/api/v1/{item_type}/{item_id}/attachments"

    for file_path in attachment_paths:
        try:
            with open(file_path, "rb") as f:
                _thehive_request(
                    "POST", url,
                    headers=headers,
                    files=[("attachments", (os.path.basename(file_path), f))],
                    verify=_certificate_path(),
                )
        except pybreaker.CircuitBreakerError as e:
            update_cases_logger.warning("[breaker:thehive] open — add_attachments_to_item skipped: %s", e)
            return
        except requests.exceptions.RequestException as e:
            update_cases_logger.error(f"Error adding attachment {file_path}: {e}")
        except Exception as e:
            update_cases_logger.error(f"Error opening attachment {file_path}: {e}")


def add_comment_to_item(item_type, item_id, comment, thehive_url, api_key, *, always_append: bool = False):
    if item_type not in ("alert", "case"):
        update_cases_logger.error(f"add_comment_to_item: invalid item_type {item_type!r}, skipping")
        return

    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {api_key}",
    }
    url_add_comment = f"{thehive_url}/api/v1/{item_type}/{item_id}/comment"
    def url_modify_comment(comment_id):
        return f"{thehive_url}/api/v1/comment/{comment_id}/"
    url_query_comments = f"{thehive_url}/api/v1/query?name=get-alert-comments-{item_id}"
    query_comments = {
        "query": [
            {
                "_name": {"alert": "getAlert", "case": "getCase"}[item_type],
                "idOrName": item_id,
            },
            {"_name": "comments"},
            {"_name": "sort", "_fields": [{"_createdAt": "desc"}]},
            {"_name": "page", "from": 0, "to": 1},
        ]
    }

    if always_append:
        try:
            _thehive_request("POST", url_add_comment, headers=headers, json=comment, verify=_certificate_path())
        except pybreaker.CircuitBreakerError as e:
            update_cases_logger.warning("[breaker:thehive] open — add_comment_to_item skipped: %s", e)
        except requests.exceptions.RequestException as e:
            update_cases_logger.error(f"Error adding comment to {item_type} {item_id}: {e}")
        return

    try:
        response = _thehive_request(
            "POST", url_query_comments,
            json=query_comments, headers=headers, verify=_certificate_path(),
        )
        response_data = response.json()

        if response_data:
            existing = response_data[0]
            too_old = existing["createdAt"] < (datetime.now().timestamp() * 1000) - 600000
            wrong_user = existing["createdBy"] != _thehive_config().get("user")
            if too_old or wrong_user:
                _thehive_request("POST", url_add_comment, headers=headers, json=comment, verify=_certificate_path())
            else:
                _thehive_request(
                    "PATCH", url_modify_comment(existing["_id"]),
                    headers=headers, json=comment, verify=_certificate_path(),
                )
        else:
            _thehive_request("POST", url_add_comment, headers=headers, json=comment, verify=_certificate_path())

    except pybreaker.CircuitBreakerError as e:
        update_cases_logger.warning("[breaker:thehive] open — add_comment_to_item skipped: %s", e)
    except requests.exceptions.RequestException as e:
        update_cases_logger.error(f"Error querying comments for {item_type} {item_id}: {e}")
        try:
            _thehive_request("POST", url_add_comment, headers=headers, json=comment, verify=_certificate_path())
        except pybreaker.CircuitBreakerError as e2:
            update_cases_logger.warning("[breaker:thehive] open — fallback comment skipped: %s", e2)
        except requests.exceptions.RequestException as e2:
            update_cases_logger.error(f"Error adding comment to {item_type} {item_id}: {e2}")