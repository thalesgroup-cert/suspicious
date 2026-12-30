"""A case as an OCSF 1.9.0 Detection Finding (class 2004).

Verdict text, indicators and AI model come from the same `CaseReport` the Markdown report renders, so
they follow its per-viewer rules. The email block is read from the mail: its addresses and subject are
already in the preview image for anyone who can open the case."""
from __future__ import annotations

from email.utils import getaddresses

OCSF_VERSION = "1.9.0"

_SEVERITY = {
    "Safe": (1, "Informational"), "AllowListed": (1, "Informational"),
    "Suspicious": (3, "Medium"), "Dangerous": (4, "High"),
}
_OBSERVABLE_TYPES = {
    "domain": (1, "Hostname"), "ip": (2, "IP Address"), "mail": (5, "Email Address"),
    "url": (6, "URL String"), "hash": (8, "Hash"), "file": (8, "Hash"),
}


def _addresses(raw: str) -> list[str]:
    return [address for _name, address in getaddresses([raw or ""]) if address]


def _confidence(score: int) -> tuple[int, str]:
    if score <= 33:
        return 1, "Low"
    return (2, "Medium") if score <= 66 else (3, "High")


def _email(case) -> dict:
    mail = case.fileOrMail.mail
    sender = _addresses(mail.mail_from)
    email = {
        "subject": mail.subject, "from": sender[0] if sender else "",
        "to": _addresses(mail.to), "message_uid": mail.mail_id,
    }
    return {key: value for key, value in email.items() if value}


def _observables(report, sender: str) -> list[dict]:
    # rows is empty for a file case and for a small indicator group, which carry their blocks instead
    items = report.rows or report.blocks or ([report.case_analysis] if report.case_analysis else [])
    pairs = [(item.type, item.value) for item in items]
    if sender:
        pairs.append(("mail", sender))
    return [
        {"type_id": _OBSERVABLE_TYPES[kind][0], "type": _OBSERVABLE_TYPES[kind][1], "value": value}
        for kind, value in dict.fromkeys(pairs)
        if value and kind in _OBSERVABLE_TYPES
    ]


def build_finding(case, report, *, product_version: str) -> dict:
    """``case`` must be finalised; ``report`` is its CaseReport for the viewer asking."""
    time_ms = int((case.finalized_at or case.last_update).timestamp() * 1000)
    first = case.verdicts.first()
    activity_id, activity = (2, "Update") if first and first.results != case.results else (1, "Create")
    severity_id, severity = _SEVERITY.get(case.results, (0, "Unknown"))

    finding_info = {
        "uid": f"suspicious-case-{case.pk}",
        "title": f"Suspicious case {case.pk}: {case.results}",
        "analytic": {"name": "Suspicious verdict", "type_id": 1, "type": "Rule"},
    }
    if report.why:
        finding_info["desc"] = " ".join(report.why)
    if report.ai:
        finding_info["related_analytics"] = [{
            "name": "AI mail classifier", "type_id": 4, "type": "Learning (ML/DL)",
            "version": str(report.ai["model_version"]),
        }]

    finding = {
        "class_uid": 2004, "class_name": "Detection Finding",
        "category_uid": 2, "category_name": "Findings",
        "activity_id": activity_id, "activity_name": activity,
        "type_uid": 200400 + activity_id, "type_name": f"Detection Finding: {activity}",
        "time": time_ms,
        "severity_id": severity_id, "severity": severity,
        "message": report.lead or finding_info["title"],
        "metadata": {
            "version": OCSF_VERSION,
            "uid": f"suspicious-case-{case.pk}-{time_ms}",
            "product": {"name": "Suspicious", "vendor_name": "Thales Group CERT", "version": product_version},
        },
        "finding_info": finding_info,
        "unmapped": {"suspicious_case_id": case.pk, "suspicious_verdict": case.results},
    }
    if case.final_confidence:
        score = round(case.final_confidence)
        finding["confidence_score"] = score
        finding["confidence_id"], finding["confidence"] = _confidence(score)
    if report.kind in ("mail", "file"):  # the app shows no score for indicator cases
        finding["risk_score"] = round(case.final_score * 10)
    sender = ""
    if report.kind == "mail":
        email = _email(case)
        sender = email.get("from", "")
        finding["evidences"] = [{"email": email}]
    finding["observables"] = _observables(report, sender)
    return finding
