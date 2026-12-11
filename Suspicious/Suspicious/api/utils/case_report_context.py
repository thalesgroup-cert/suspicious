"""Pure, ORM-free template context builder for Jinja2 Markdown case reports.

Assembles a strictly sanitized tree of Python primitives (`dict`, `list`, `str`,
`int`, `float`, `bool`, `None`) from `CaseReport` and optional `Case` metadata,
including pruned and RBAC-gated Cortex `AnalyzerReport` payloads
(`analyzer_reports` and `analyzers_by_name`).
No Django ORM `Model`, `QuerySet`, `Manager`, or `HttpRequest` instance ever
enters the returned dictionary, and RBAC visibility (`elevated`) is enforced
before data reaches the template engine.
"""
from __future__ import annotations

import dataclasses
import os
import uuid
from collections.abc import Mapping
from datetime import date, datetime, timezone as dt_tz
from decimal import Decimal
from enum import Enum
from pathlib import Path
from typing import Any

from api.utils.case_report_model import CaseReport
from api.utils.report_facts import LEGEND, iso_utc

MAX_ANALYZER_DEPTH = 14
MAX_ANALYZER_LIST_ITEMS = 250
MAX_ANALYZER_STRING_CHARS = 16_384

_PRUNED_ANALYZER_BLOB_KEYS = frozenset(
    {
        "screenshot",
        "screenshots",
        "raw_screenshot",
        "screenshot_base64",
        "png_base64",
        "dom",
        "dom_snapshot",
        "har",
    }
)

_SOC_ACTIONS: dict[str, str] = {
    "Dangerous": (
        "Block the listed observables at the perimeter and notify the reporter; "
        "treat as a confirmed threat."
    ),
    "Suspicious": (
        "Review the listed observables against the analyzer evidence; block if confirmed."
    ),
    "Safe": "No action required; close the case.",
    "AllowListed": "No action required; item matched an organisation allow-list entry.",
    "Inconclusive": "Insufficient signal, escalate for manual analyst review.",
    "Unchallenged": "No action required unless new telemetry surfaces.",
    "Failure": "Inspect failed analyzer jobs and re-run case analysis.",
}

_REPORTER_GUIDANCE: dict[str, str] = {
    "Dangerous": "Contact your cybersecurity representative if you already interacted with it.",
    "Suspicious": (
        "Exercise caution. Avoid interacting with any files or links until "
        "further investigation has been completed."
    ),
    "Safe": (
        "No threats were detected. You may proceed, but remain vigilant: "
        "no analysis is 100 % conclusive."
    ),
    "Inconclusive": (
        "Our analyzers could not reach a definitive verdict. "
        "Treat the item with caution until a human review is completed."
    ),
    "Unchallenged": (
        "The result stands as assessed. No challenge was submitted within the allowed window."
    ),
    "AllowListed": (
        "This item is on the organisation allow-list and has been cleared automatically."
    ),
    "Failure": (
        "The analysis process encountered an error. "
        "Our team has been notified and will review the case manually."
    ),
}

_FLAGGED_BANDS = frozenset({"Dangerous", "Suspicious"})
_LEVEL_TO_BAND: dict[str, str] = {
    "malicious": "Dangerous",
    "dangerous": "Dangerous",
    "critical": "Dangerous",
    "suspicious": "Suspicious",
    "safe": "Safe",
    "info": "Inconclusive",
    "inconclusive": "Inconclusive",
    "failure": "Failure",
}

_FORBIDDEN_MRO_NAMES = frozenset(
    {
        "django.db.models.base.Model",
        "django.db.models.query.QuerySet",
        "django.db.models.manager.BaseManager",
        "django.http.request.HttpRequest",
        "rest_framework.request.Request",
    }
)


def _is_orm_or_request(obj: Any) -> bool:
    """Detect Django ORM models, querysets, managers, or HTTP requests."""
    for cls in type(obj).__mro__:
        if f"{cls.__module__}.{cls.__qualname__}" in _FORBIDDEN_MRO_NAMES:
            return True
    return False


def _as_bool_opt(value: Any, default: bool = False) -> bool:
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in ("true", "1", "yes", "on"):
            return True
        if lowered in ("false", "0", "no", "off"):
            return False
    return bool(value)


def sanitize_for_template(value: Any) -> Any:
    """Recursively convert rich Python values into pure JSON-safe primitives.

    Raises `TypeError` if a Django ORM `Model`, `QuerySet`, `Manager`, or
    `HttpRequest` is passed, guaranteeing zero ORM leakage into Jinja2.
    """
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, Enum):
        return sanitize_for_template(value.value)
    if isinstance(value, (int, float, str)):
        return value
    if isinstance(value, datetime):
        return iso_utc(value) or value.isoformat()
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, Decimal):
        return float(value)
    if isinstance(value, (uuid.UUID, Path)):
        return str(value)
    if _is_orm_or_request(value):
        raise TypeError(
            f"Refusing to expose ORM/request object of type {type(value).__name__} in template context"
        )
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {
            str(f.name): sanitize_for_template(getattr(value, f.name))
            for f in dataclasses.fields(value)
        }
    if isinstance(value, Mapping):
        return {str(k): sanitize_for_template(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [sanitize_for_template(item) for item in value]
    return str(value)


def prune_analyzer_payload(
    value: Any,
    *,
    max_depth: int = MAX_ANALYZER_DEPTH,
    max_list_items: int = MAX_ANALYZER_LIST_ITEMS,
    max_str_chars: int = MAX_ANALYZER_STRING_CHARS,
    _depth: int = 0,
) -> Any:
    """Sanitize and bound an `AnalyzerReport` JSON payload into pure primitives.

    - Strips known bulky capture/binary blob keys (`screenshot`, `screenshots`,
      `raw_screenshot`, `dom`, `har`, etc.) while preserving structured network
      telemetry such as `Urlscan.io_Scan`'s `data.requests`.
    - Truncates individual strings longer than `max_str_chars` (16 KiB, e.g.
      inline base64 blobs such as `Lookyloo_Screenshot_1_0`'s `raw` field).
    - Bounds recursion depth (`max_depth`) and list length (`max_list_items`).
    - Rejects any ORM / Request object via `_is_orm_or_request()`.
    """
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, Enum):
        return prune_analyzer_payload(
            value.value,
            max_depth=max_depth,
            max_list_items=max_list_items,
            max_str_chars=max_str_chars,
            _depth=_depth,
        )
    if isinstance(value, (int, float)):
        return value
    if isinstance(value, str):
        if len(value) > max_str_chars:
            return f"{value[:max_str_chars]}... [truncated, {len(value)} chars]"
        return value
    if isinstance(value, datetime):
        return iso_utc(value) or value.isoformat()
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, Decimal):
        return float(value)
    if isinstance(value, (uuid.UUID, Path)):
        text = str(value)
        return (
            f"{text[:max_str_chars]}... [truncated, {len(text)} chars]"
            if len(text) > max_str_chars
            else text
        )
    if _is_orm_or_request(value):
        raise TypeError(
            f"Refusing to expose ORM/request object of type {type(value).__name__} in analyzer payload"
        )
    if _depth >= max_depth:
        return None
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {
            str(f.name): prune_analyzer_payload(
                getattr(value, f.name),
                max_depth=max_depth,
                max_list_items=max_list_items,
                max_str_chars=max_str_chars,
                _depth=_depth + 1,
            )
            for f in dataclasses.fields(value)
            if str(f.name).lower() not in _PRUNED_ANALYZER_BLOB_KEYS
        }
    if isinstance(value, Mapping):
        pruned_dict: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if key_str.lower() in _PRUNED_ANALYZER_BLOB_KEYS:
                continue
            pruned_dict[key_str] = prune_analyzer_payload(
                v,
                max_depth=max_depth,
                max_list_items=max_list_items,
                max_str_chars=max_str_chars,
                _depth=_depth + 1,
            )
        return pruned_dict
    if isinstance(value, (list, tuple, set, frozenset)):
        seq = list(value)
        capped = seq[:max_list_items]
        return [
            prune_analyzer_payload(
                item,
                max_depth=max_depth,
                max_list_items=max_list_items,
                max_str_chars=max_str_chars,
                _depth=_depth + 1,
            )
            for item in capped
        ]
    text = str(value)
    if len(text) > max_str_chars:
        return f"{text[:max_str_chars]}... [truncated, {len(text)} chars]"
    return text


def assert_no_orm_instances(node: Any) -> None:
    """Walk a constructed context dictionary and assert only pure primitives exist."""
    if node is None or isinstance(node, (bool, int, float, str)):
        return
    if _is_orm_or_request(node):
        raise TypeError(f"ORM/request object leaked into context: {type(node).__name__}")
    if isinstance(node, dict):
        for k, v in node.items():
            if not isinstance(k, str):
                raise TypeError(f"Non-string dictionary key in template context: {type(k).__name__}")
            assert_no_orm_instances(v)
        return
    if isinstance(node, list):
        for item in node:
            assert_no_orm_instances(item)
        return
    raise TypeError(f"Non-primitive type in template context: {type(node).__name__}")


def _safe_section(section_name: str) -> dict[str, Any]:
    """Read a runtime/settings config section without failing when DB is unavailable."""
    try:
        from settings.config import get_section

        data = get_section(section_name)
        if isinstance(data, Mapping):
            return dict(data)
    except (Exception, AssertionError):
        pass
    try:
        from suspicious._config_common import settings_get

        fallback = settings_get(section_name, {})
        if isinstance(fallback, Mapping):
            return dict(fallback)
    except Exception:
        pass
    return {}


def _resolve_elevated(case: Any, viewer: Any, elevated: bool | None) -> bool:
    if elevated is not None:
        return bool(elevated)
    if case is None or viewer is None:
        return False
    try:
        from api.permissions.submissions import has_elevated_view

        return bool(has_elevated_view(viewer, case))
    except Exception:
        return False


def _redact_report_dict_for_rbac(report_dict: dict[str, Any], *, elevated: bool) -> dict[str, Any]:
    """Defense-in-depth RBAC redaction on serialized `report` dictionary."""
    ai = report_dict.get("ai")
    if not elevated and isinstance(ai, dict):
        ai = dict(ai)
        ai["cross_check"] = None
        camp = ai.get("campaign")
        if isinstance(camp, dict):
            camp = {k: v for k, v in camp.items() if k not in ("labels", "members_disagree")}
            ai["campaign"] = camp
        report_dict["ai"] = ai
    return report_dict


def _normalize_level(level: Any) -> str:
    raw = str(level or "").strip()
    if not raw:
        return "Inconclusive"
    return _LEVEL_TO_BAND.get(raw.lower(), raw)


def _extract_case_dict(case: Any, report_dict: dict[str, Any]) -> dict[str, Any]:
    if case is None:
        conf_raw = report_dict.get("confidence")
        conf_num: float | None = None
        if isinstance(conf_raw, str) and conf_raw.endswith("%"):
            try:
                conf_num = float(conf_raw[:-1])
            except ValueError:
                conf_num = None
        return {
            "id": report_dict.get("case_id"),
            "status": "Done",
            "lifecycle_state": "FINALIZED",
            "results": report_dict.get("band") or "Inconclusive",
            "final_score": None,
            "final_confidence": conf_num,
            "score": None,
            "confidence": conf_num,
            "results_ai": None,
            "score_ai": None,
            "confidence_ai": None,
            "category_ai": None,
            "analysis_done": 0,
            "creation_date": report_dict.get("created"),
            "last_update": report_dict.get("generated"),
            "finalized_at": report_dict.get("generated"),
            "dispatched_at": None,
            "external_ref": "",
            "thehive_alert_id": "",
            "is_allowlisted": False,
            "is_denylisted": False,
            "list_reason": "",
            "inconclusive_reason": "",
            "is_challenged": False,
            "is_challengeable": False,
            "challenged_result": "Unchallenged",
            "challenge_proposed_result": "",
            "challenge_reason": "",
            "reviewed_by": None,
            "campaign": None,
        }

    reviewed_by: str | None = None
    if getattr(case, "last_update_by_id", None):
        try:
            reviewed_by = case.last_update_by.get_username()
        except Exception:
            reviewed_by = None

    campaign_dict: dict[str, Any] | None = None
    try:
        membership = getattr(case, "campaign_membership", None)
        if membership is not None and getattr(membership, "campaign", None) is not None:
            campaign_dict = {
                "ref": str(membership.campaign.ref or ""),
                "title": str(membership.campaign.title or ""),
            }
    except Exception:
        campaign_dict = None

    return sanitize_for_template(
        {
            "id": case.pk,
            "status": getattr(case, "status", ""),
            "lifecycle_state": getattr(case, "lifecycle_state", ""),
            "results": getattr(case, "results", ""),
            "final_score": getattr(case, "final_score", None),
            "final_confidence": getattr(case, "final_confidence", None),
            "score": getattr(case, "score", None),
            "confidence": getattr(case, "confidence", None),
            "results_ai": getattr(case, "results_ai", None),
            "score_ai": getattr(case, "score_ai", None),
            "confidence_ai": getattr(case, "confidence_ai", None),
            "category_ai": getattr(case, "category_ai", None),
            "analysis_done": int(getattr(case, "analysis_done", 0) or 0),
            "creation_date": iso_utc(getattr(case, "creation_date", None)),
            "last_update": iso_utc(getattr(case, "last_update", None)),
            "finalized_at": iso_utc(getattr(case, "finalized_at", None)),
            "dispatched_at": iso_utc(getattr(case, "dispatched_at", None)),
            "external_ref": getattr(case, "external_ref", "") or "",
            "thehive_alert_id": getattr(case, "thehive_alert_id", "") or "",
            "is_allowlisted": bool(getattr(case, "is_allowlisted", False)),
            "is_denylisted": bool(getattr(case, "is_denylisted", False)),
            "list_reason": getattr(case, "list_reason", "") or "",
            "inconclusive_reason": getattr(case, "inconclusive_reason", "") or "",
            "is_challenged": bool(getattr(case, "is_challenged", False)),
            "is_challengeable": bool(getattr(case, "is_challengeable", False)),
            "challenged_result": getattr(case, "challenged_result", "") or "",
            "challenge_proposed_result": getattr(case, "challenge_proposed_result", "") or "",
            "challenge_reason": getattr(case, "challenge_reason", "") or "",
            "reviewed_by": reviewed_by,
            "campaign": campaign_dict,
        }
    )


def _extract_subject_artifact(case: Any, report_dict: dict[str, Any]) -> dict[str, Any] | None:
    if case is None:
        return None

    fom = getattr(case, "fileOrMail", None) if getattr(case, "fileOrMail_id", None) else None
    if fom is not None and getattr(fom, "mail_id", None):
        mail = fom.mail
        header = getattr(mail, "mail_header", None) if getattr(mail, "mail_header_id", None) else None
        body = getattr(mail, "mail_body", None) if getattr(mail, "mail_body_id", None) else None
        attachments: list[dict[str, Any]] = []
        try:
            att_qs = mail.mail_attachments.select_related("file", "file__linked_hash").order_by("id")
            for att in att_qs:
                f_obj = getattr(att, "file", None)
                if f_obj is None:
                    continue
                raw_name = getattr(getattr(f_obj, "file_path", None), "name", "") or ""
                sha256 = getattr(getattr(f_obj, "linked_hash", None), "value", "") or ""
                attachments.append(
                    {
                        "filename": os.path.basename(raw_name) or sha256 or str(f_obj.pk),
                        "filetype": getattr(f_obj, "filetype", "") or "unknown",
                        "size": int(getattr(f_obj, "size", 0) or 0),
                        "sha256": sha256,
                        "level": _normalize_level(
                            getattr(att, "attachment_level", None) or getattr(f_obj, "file_level", None)
                        ),
                        "score": getattr(att, "attachment_score", None),
                    }
                )
        except Exception:
            attachments = []

        subject = getattr(mail, "subject", "") or ""
        return sanitize_for_template(
            {
                "kind": "mail",
                "summary": subject or getattr(mail, "mail_id", "") or f"Mail #{mail.pk}",
                "mail": {
                    "subject": subject,
                    "mail_from": getattr(mail, "mail_from", "") or "",
                    "to": getattr(mail, "to", "") or "",
                    "cc": getattr(mail, "cc", "") or "",
                    "mail_id": getattr(mail, "mail_id", "") or "",
                    "date": iso_utc(getattr(mail, "date", None)),
                    "reported_by": getattr(mail, "reportedBy", "") or "",
                    "reporter_note": getattr(mail, "reporterNote", "") or "",
                    "header_level": _normalize_level(getattr(header, "header_level", None))
                    if header is not None
                    else None,
                    "header_score": getattr(header, "header_score", None) if header is not None else None,
                    "body_level": _normalize_level(getattr(body, "body_level", None))
                    if body is not None
                    else None,
                    "body_score": getattr(body, "body_score", None) if body is not None else None,
                },
                "attachments": attachments,
            }
        )

    if fom is not None and getattr(fom, "file_id", None):
        f_obj = fom.file
        raw_name = getattr(getattr(f_obj, "file_path", None), "name", "") or ""
        sha256 = getattr(getattr(f_obj, "linked_hash", None), "value", "") or ""
        filename = os.path.basename(raw_name) or sha256 or str(f_obj.pk)
        file_info = {
            "filename": filename,
            "filetype": getattr(f_obj, "filetype", "") or "unknown",
            "size": int(getattr(f_obj, "size", 0) or 0),
            "sha256": sha256,
            "level": _normalize_level(getattr(f_obj, "file_level", None)),
            "score": getattr(f_obj, "file_score", None),
        }
        return sanitize_for_template(
            {
                "kind": "file",
                "summary": filename,
                "file": file_info,
                **file_info,
            }
        )

    if getattr(case, "nonFileIocs_id", None):
        nfi = case.nonFileIocs
        ioc_type = "indicator"
        ioc_value = str(case.pk)
        if getattr(nfi, "url_id", None) and getattr(nfi, "url", None) is not None:
            ioc_type = "url"
            ioc_value = getattr(nfi.url, "address", "") or str(nfi.url_id)
        elif getattr(nfi, "ip_id", None) and getattr(nfi, "ip", None) is not None:
            ioc_type = "ip"
            ioc_value = getattr(nfi.ip, "address", "") or str(nfi.ip_id)
        elif getattr(nfi, "hash_id", None) and getattr(nfi, "hash", None) is not None:
            ioc_type = "hash"
            ioc_value = getattr(nfi.hash, "value", "") or str(nfi.hash_id)
        elif getattr(nfi, "domain_id", None) and getattr(nfi, "domain", None) is not None:
            ioc_type = "domain"
            ioc_value = (
                getattr(nfi.domain, "value", None)
                or getattr(nfi.domain, "address", None)
                or str(nfi.domain_id)
            )
        return sanitize_for_template(
            {
                "kind": "ioc",
                "summary": ioc_value,
                "ioc": {"type": ioc_type, "value": ioc_value},
            }
        )

    if getattr(case, "observable_group_id", None):
        grp = case.observable_group
        label = getattr(grp, "label", "") or ""
        count = len(report_dict.get("rows") or report_dict.get("blocks") or [])
        summary = label or f"Observable group #{grp.pk} ({count} indicator(s))"
        return sanitize_for_template(
            {
                "kind": "group",
                "summary": summary,
                "group": {"id": grp.pk, "label": label, "count": count},
            }
        )

    return None


def _extract_derived_observables(case: Any) -> list[dict[str, Any]]:
    if case is None:
        return []
    try:
        items = []
        for d in case.derived_observables.all().order_by("id"):
            items.append(
                {
                    "child_type": str(d.child_type or ""),
                    "child_value": str(d.child_value or ""),
                    "child_band": str(d.child_band) if d.child_band else None,
                    "via_analyzer": str(d.via_analyzer or ""),
                    "parent_type": str(d.parent_type or ""),
                    "escalation_note": str(d.escalation_note or ""),
                    "created_at": iso_utc(getattr(d, "created_at", None)),
                }
            )
        return sanitize_for_template(items)
    except Exception:
        return []


def _report_target_fk_key(rep: Any) -> tuple[str, Any]:
    for attr, label in (
        ("url_id", "url"),
        ("domain_id", "domain"),
        ("mail_id", "mail"),
        ("hash_id", "hash"),
        ("file_id", "file"),
        ("ip_id", "ip"),
        ("mail_body_id", "mail_body"),
        ("mail_header_id", "mail_header"),
    ):
        val = getattr(rep, attr, None)
        if val:
            return (label, val)
    return ("unknown", getattr(rep, "pk", None))


def _resolve_report_target_value(rep: Any, case: Any) -> str:
    if getattr(rep, "url_id", None) and getattr(rep, "url", None) is not None:
        return str(getattr(rep.url, "address", "") or rep.url_id)
    if getattr(rep, "domain_id", None) and getattr(rep, "domain", None) is not None:
        return str(
            getattr(rep.domain, "value", None)
            or getattr(rep.domain, "address", None)
            or rep.domain_id
        )
    if getattr(rep, "ip_id", None) and getattr(rep, "ip", None) is not None:
        return str(getattr(rep.ip, "address", "") or rep.ip_id)
    if getattr(rep, "hash_id", None) and getattr(rep, "hash", None) is not None:
        return str(getattr(rep.hash, "value", "") or rep.hash_id)
    if getattr(rep, "file_id", None) and getattr(rep, "file", None) is not None:
        raw_name = getattr(getattr(rep.file, "file_path", None), "name", "") or ""
        sha256 = getattr(getattr(rep.file, "linked_hash", None), "value", "") or ""
        return str(os.path.basename(raw_name) or sha256 or rep.file_id)
    if getattr(rep, "mail_id", None) and getattr(rep, "mail", None) is not None:
        return str(getattr(rep.mail, "address", "") or rep.mail_id)
    if getattr(rep, "mail_body_id", None):
        fom = getattr(case, "fileOrMail", None) if getattr(case, "fileOrMail_id", None) else None
        mail = getattr(fom, "mail", None) if fom is not None and getattr(fom, "mail_id", None) else None
        if mail is not None:
            subj = getattr(mail, "subject", "") or getattr(mail, "mail_id", "")
            if subj:
                return str(subj)
        body_obj = getattr(rep, "mail_body", None)
        return str(getattr(body_obj, "fuzzy_hash", "") or rep.mail_body_id)
    if getattr(rep, "mail_header_id", None):
        fom = getattr(case, "fileOrMail", None) if getattr(case, "fileOrMail_id", None) else None
        mail = getattr(fom, "mail", None) if fom is not None and getattr(fom, "mail_id", None) else None
        if mail is not None:
            subj = getattr(mail, "subject", "") or getattr(mail, "mail_id", "")
            if subj:
                return str(subj)
        hdr_obj = getattr(rep, "mail_header", None)
        return str(getattr(hdr_obj, "fuzzy_hash", "") or rep.mail_header_id)
    return ""


def _extract_analyzer_reports(
    case: Any,
    *,
    elevated: bool,
    config: Mapping[str, Any] | None = None,
    include_payloads: bool = True,
) -> tuple[list[dict[str, Any]], dict[str, list[dict[str, Any]]]]:
    """Extract deduplicated, pruned, RBAC-gated Cortex `AnalyzerReport` dicts for `case`.

    Supports all four case shapes (`mail`, `file` + `linked_hash`, `observable_group`,
    and `nonFileIocs`: `url`, `ip`, `hash`, `domain`) as well as derived observables.
    """
    if case is None:
        return [], {}

    cfg = (
        dict(config)
        if isinstance(config, Mapping)
        else _safe_section("integrations.markdown_report")
    )
    expose_raw_to_reporters = _as_bool_opt(
        cfg.get("expose_analyzer_raw_to_reporters"), default=False
    )
    allow_raw = bool(include_payloads and (elevated or expose_raw_to_reporters))

    try:
        from django.db import models as dj_models
        from api.utils.analyzer_reports import ANALYZER_REPORT_SELECT_RELATED
        from cortex_job.cortex_utils.case_targets import (
            _FIELD_BY_TYPE,
            build_analyzer_report_filter,
            collect_case_targets,
        )
        from cortex_job.models import AnalyzerReport

        raw_targets = list(collect_case_targets(case))
        seen_targets = {(dtype, inst.pk) for inst, dtype in raw_targets if inst is not None and inst.pk is not None}

        def _add_extra(inst: Any, dtype: str) -> None:
            if inst is None or getattr(inst, "pk", None) is None:
                return
            key = (dtype, inst.pk)
            if key not in seen_targets and dtype in _FIELD_BY_TYPE:
                seen_targets.add(key)
                raw_targets.append((inst, dtype))

        # Ensure file submissions and mail attachments also pull hash-targeted AnalyzerReports
        # (matching `score_process.scoring.observable_collect.file_reports`).
        fom = getattr(case, "fileOrMail", None) if getattr(case, "fileOrMail_id", None) else None
        if fom is not None:
            if getattr(fom, "file_id", None) and getattr(fom, "file", None) is not None:
                if getattr(fom.file, "linked_hash_id", None):
                    _add_extra(fom.file.linked_hash, "hash")
            if getattr(fom, "mail_id", None) and getattr(fom, "mail", None) is not None:
                for att in fom.mail.mail_attachments.exclude(file_id__isnull=True).select_related(
                    "file__linked_hash"
                ):
                    if getattr(att.file, "linked_hash_id", None):
                        _add_extra(att.file.linked_hash, "hash")

        if getattr(case, "nonFileIocs_id", None) and getattr(case, "nonFileIocs", None) is not None:
            nfi = case.nonFileIocs
            if getattr(nfi, "domain_id", None) and getattr(nfi, "domain", None) is not None:
                _add_extra(nfi.domain, "domain")

        q_filter = build_analyzer_report_filter(raw_targets) if raw_targets else dj_models.Q()
        for d in case.derived_observables.all():
            fk_col = _FIELD_BY_TYPE.get(str(d.child_type or "").lower())
            if fk_col and getattr(d, "child_id", None):
                q_filter |= dj_models.Q(**{fk_col: d.child_id})

        if not q_filter:
            return [], {}

        qs = (
            AnalyzerReport.objects.filter(q_filter)
            .select_related(*ANALYZER_REPORT_SELECT_RELATED, "file__linked_hash")
            .order_by("-creation_date", "-pk")
        )
        if not allow_raw:
            qs = qs.defer("report_full", "report_summary", "report_taxonomy")

        seen_pairs: set[tuple[Any, tuple[str, Any]]] = set()
        items: list[dict[str, Any]] = []
        for rep in qs:
            dedup_key = (getattr(rep, "analyzer_id", None), _report_target_fk_key(rep))
            if dedup_key in seen_pairs:
                continue
            seen_pairs.add(dedup_key)

            analyzer_obj = getattr(rep, "analyzer", None) if getattr(rep, "analyzer_id", None) else None
            analyzer_name = str(getattr(analyzer_obj, "name", "") or "")
            raw_tier = getattr(analyzer_obj, "tier", None) if analyzer_obj is not None else None
            tier = int(raw_tier) if raw_tier is not None else None
            target_val = _resolve_report_target_value(rep, case)

            enrichment_raw = getattr(rep, "enrichment", None)
            enrichment_clean = (
                prune_analyzer_payload(enrichment_raw)
                if (include_payloads and enrichment_raw is not None)
                else None
            )

            if allow_raw:
                summary_raw = getattr(rep, "report_summary", None)
                taxonomy_raw = getattr(rep, "report_taxonomy", None)
                full_raw = getattr(rep, "report_full", None)
                summary_clean = prune_analyzer_payload(summary_raw) if summary_raw is not None else None
                taxonomy_clean = prune_analyzer_payload(taxonomy_raw) if taxonomy_raw is not None else None
                full_clean = prune_analyzer_payload(full_raw) if full_raw is not None else None
            else:
                summary_clean = None
                taxonomy_clean = None
                full_clean = None

            entry = {
                "id": int(rep.pk) if rep.pk is not None else None,
                "cortex_job_id": str(getattr(rep, "cortex_job_id", "") or ""),
                "analyzer_name": analyzer_name,
                "tier": tier,
                "type": str(getattr(rep, "type", "") or ""),
                "target": target_val,
                "status": str(getattr(rep, "status", "") or ""),
                "level": str(getattr(rep, "level", "") or ""),
                "band": _normalize_level(getattr(rep, "level", None)),
                "score": sanitize_for_template(getattr(rep, "score", None)),
                "confidence": sanitize_for_template(getattr(rep, "confidence", None)),
                "created_at": iso_utc(getattr(rep, "creation_date", None)),
                "enrichment": enrichment_clean,
                "summary": summary_clean,
                "taxonomy": taxonomy_clean,
                "full": full_clean,
            }
            items.append(entry)

        items.sort(
            key=lambda r: (
                r["tier"] if r["tier"] is not None else 99,
                r["analyzer_name"].lower(),
                r["type"],
                r["target"],
                r["id"] or 0,
            )
        )
        by_name: dict[str, list[dict[str, Any]]] = {}
        for item in items:
            by_name.setdefault(item["analyzer_name"], []).append(item)
        return items, by_name
    except Exception:
        return [], {}


def _extract_comments(case: Any, *, elevated: bool) -> list[dict[str, Any]]:
    """Return case comments ordered chronologically, enforcing RBAC on `is_internal`."""
    if case is None:
        return []
    try:
        qs = case.comments.select_related("author").order_by("created_at", "id")
        if not elevated:
            qs = qs.filter(is_internal=False)
        out = []
        for c in qs:
            if not elevated and getattr(c, "is_internal", False):
                continue
            try:
                author_name = c.author.get_username()
            except Exception:
                author_name = str(getattr(c, "author_id", ""))
            out.append(
                {
                    "id": c.pk,
                    "author": author_name,
                    "body": str(c.body or ""),
                    "is_internal": bool(c.is_internal),
                    "created_at": iso_utc(getattr(c, "created_at", None)) or "",
                }
            )
        return sanitize_for_template(out)
    except Exception:
        return []


def _build_recommendations(case: Any, report_dict: dict[str, Any]) -> dict[str, Any]:
    band = str(report_dict.get("band") or "Inconclusive")
    soc_action = _SOC_ACTIONS.get(band, _SOC_ACTIONS["Inconclusive"])

    reporter_guidance = _REPORTER_GUIDANCE.get(
        band, "Please review the case details on the portal."
    )
    if case is not None:
        ve = getattr(case, "verdict_explanation", None)
        if isinstance(ve, Mapping) and str(ve.get("band") or "").lower() == band.lower():
            para = ve.get("reporter_paragraph")
            if isinstance(para, str) and para.strip():
                reporter_guidance = para.strip()

    candidates: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for collection_key in ("rows", "blocks"):
        for entry in report_dict.get(collection_key) or []:
            if not isinstance(entry, Mapping):
                continue
            entry_band = str(entry.get("band") or "")
            entry_type = str(entry.get("type") or "")
            entry_value = str(entry.get("value") or "")
            if entry_band in _FLAGGED_BANDS and entry_type != "mail" and entry_value:
                dedup_key = (entry_type, entry_value)
                if dedup_key not in seen:
                    seen.add(dedup_key)
                    candidates.append(
                        {"type": entry_type, "value": entry_value, "band": entry_band}
                    )

    return sanitize_for_template(
        {
            "soc_action": soc_action,
            "reporter_guidance": reporter_guidance,
            "blocking_candidates": candidates,
        }
    )


def _build_meta(
    case_id: Any,
    report_dict: dict[str, Any],
    *,
    elevated: bool,
    template_source: str,
    config: Mapping[str, Any] | None,
) -> dict[str, Any]:
    cfg = (
        dict(config)
        if isinstance(config, Mapping)
        else _safe_section("integrations.markdown_report")
    )
    branding = _safe_section("branding")
    email_links = _safe_section("email.links")

    company_name = str(branding.get("company_name") or "Suspicious")
    contact_email = str(branding.get("contact_email") or "")

    ui_base_url = str(cfg.get("ui_base_url") or "").strip().rstrip("/")
    portal_case_url = ""
    if ui_base_url and case_id is not None:
        portal_case_url = f"{ui_base_url}/submissions?q={case_id}&open={case_id}"
    elif case_id is not None:
        submissions_link = str(email_links.get("submissions") or "").strip()
        if submissions_link:
            portal_case_url = f"{submissions_link}?q={case_id}&open={case_id}"

    return sanitize_for_template(
        {
            "company_name": company_name,
            "contact_email": contact_email,
            "portal_case_url": portal_case_url,
            "tlp": str(cfg.get("default_tlp") or "").strip(),
            "pap": str(cfg.get("default_pap") or "").strip(),
            "audience": "analyst" if elevated else "reporter",
            "template_source": template_source,
            "generated_at": report_dict.get("generated")
            or iso_utc(datetime.now(dt_tz.utc)),
        }
    )


def build_markdown_template_context(
    case: Any,
    report: CaseReport,
    *,
    viewer: Any = None,
    elevated: bool | None = None,
    template_source: str = "builtin_default",
    config: Mapping[str, Any] | None = None,
    include_analyzer_payloads: bool = True,
) -> dict[str, Any]:
    """Build the complete ORM-free dictionary exposed to Jinja2 Markdown templates."""
    is_elevated = _resolve_elevated(case, viewer, elevated)
    report_dict = _redact_report_dict_for_rbac(
        sanitize_for_template(report), elevated=is_elevated
    )
    case_dict = _extract_case_dict(case, report_dict)
    subject_artifact = _extract_subject_artifact(case, report_dict)
    derived_observables = _extract_derived_observables(case)
    analyzer_reports, analyzers_by_name = _extract_analyzer_reports(
        case,
        elevated=is_elevated,
        config=config,
        include_payloads=include_analyzer_payloads,
    )
    comments = _extract_comments(case, elevated=is_elevated)
    recommendations = _build_recommendations(case, report_dict)
    meta = _build_meta(
        case_dict.get("id"),
        report_dict,
        elevated=is_elevated,
        template_source=template_source,
        config=config,
    )

    context = {
        "legend": LEGEND,
        "report": report_dict,
        "case": case_dict,
        "subject_artifact": subject_artifact,
        "derived_observables": derived_observables,
        "analyzer_reports": analyzer_reports,
        "analyzers_by_name": analyzers_by_name,
        "comments": comments,
        "recommendations": recommendations,
        "meta": meta,
    }
    assert_no_orm_instances(context)
    return context


def build_sample_preview_context(*, elevated: bool = True) -> dict[str, Any]:
    """Deterministic synthetic context for `POST /api/profile/report-template/preview/`."""
    from api.utils.case_report_model import IndicatorBlock, IndicatorRow
    from api.utils.report_facts import ConnectorLine, DetailGroup

    now_iso = "2026-12-02T09:00:00Z"
    sample_url = "https://login-check-example.test/auth"
    sample_block = IndicatorBlock(
        type="url",
        value=sample_url,
        band="Dangerous",
        confidence=92,
        why=["Authoritative URL analyzer flagged credential harvesting indicators."],
        findings=[
            "Page mimics enterprise SSO portal (HTTP 200)",
            "Domain registered recently",
        ],
        details=[
            DetailGroup(
                "URL",
                [("HTTP status", "200"), ("Page title", "Sign in to your account")],
            ),
        ],
        connectors=[
            ConnectorLine(
                "🔴", "Urlscan_io_Scan", "Malicious phishing kit", "Dangerous", 1
            ),
            ConnectorLine(
                "🔴", "VirusTotal_GetReport_3_1", "16/90 detections", "Dangerous", 1
            ),
        ],
        vt_link="https://www.virustotal.com/gui/url/sample",
        derived_from={"value": "attachment.html", "via_analyzer": "FileInfo_8_0"},
    )
    sample_report = CaseReport(
        case_id=1001,
        kind="mail",
        band="Dangerous",
        confidence="92%",
        threat={
            "label": "Credential Phishing",
            "category": "Phishing",
            "source": "scoring",
        },
        health=None,
        lead="Sample phishing email redirecting to a credential harvesting page.",
        reporter="sample.reporter",
        created="2026-12-02T08:55:00Z",
        generated=now_iso,
        description="All analyzers completed successfully (sample preview).",
        reporter_context="Suspicious MFA reset prompt received by email.",
        why=[
            "Tier-1 URL reputation flagged landing page as phishing.",
            "SPF/DMARC checks failed for sender domain.",
        ],
        ai={
            "result": "Dangerous",
            "sub_class": "phishing",
            "tier": "high",
            "runner_up": None,
            "model_version": "preview-v1",
            "analysed_at": "2026-12-02T08:56:00Z",
            "reads": "body text only, not headers or attachments",
            "similar_cases": [],
            "campaign": {"ref": "261202-demo1", "size": 4},
            "cross_check": {
                "facts": [{"text": "URL analyzer confirmed phishing page"}],
                "disagrees": False,
            },
        },
        case_connectors=[
            ConnectorLine("🔴", "Mail_Header_Analyzer_1_0", "SPF fail", "Dangerous", 1),
            ConnectorLine("🔴", "AI model", "Dangerous, High confidence", "Dangerous", 0),
        ],
        rows=[
            IndicatorRow(
                type="url",
                value=sample_url,
                band="Dangerous",
                top_finding="Page mimics enterprise SSO portal (HTTP 200)",
            )
        ],
        blocks=[sample_block],
        more=0,
    )
    ctx = build_markdown_template_context(
        None,
        sample_report,
        elevated=elevated,
        template_source="preview",
    )

    sample_urlscan = {
        "id": 501,
        "cortex_job_id": "preview-urlscan-501",
        "analyzer_name": "Urlscan_io_Scan",
        "tier": 1,
        "type": "url",
        "target": sample_url,
        "status": "Success",
        "level": "malicious",
        "band": "Dangerous",
        "score": 9.5,
        "confidence": 92.0,
        "created_at": now_iso,
        "enrichment": None,
        "summary": {
            "taxonomies": [
                {
                    "namespace": "urlscan.io",
                    "predicate": "Verdict",
                    "value": "malicious",
                    "level": "malicious",
                }
            ]
        },
        "taxonomy": {"level": "malicious"},
        "full": {
            "_id": "preview-scan-uuid-0001",
            "task": {
                "uuid": "preview-scan-uuid-0001",
                "url": sample_url,
                "visibility": "private",
            },
            "page": {
                "url": sample_url,
                "domain": "login-check-example.test",
                "ip": "198.51.100.42",
                "status": "200",
            },
            "data": {
                "requests": [
                    {
                        "request": {
                            "requestId": "1000.1",
                            "documentURL": sample_url,
                            "request": {
                                "url": sample_url,
                                "method": "POST",
                                "headers": {
                                    "Host": "login-check-example.test",
                                    "Referer": "https://portal-redirect.example.test/lure",
                                    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
                                },
                            },
                        },
                        "response": {
                            "response": {
                                "url": sample_url,
                                "status": 200,
                                "mimeType": "text/html",
                            }
                        },
                    }
                ]
            },
        },
    }
    sample_vt = {
        "id": 502,
        "cortex_job_id": "preview-vt-502",
        "analyzer_name": "VirusTotal_GetReport_3_1",
        "tier": 1,
        "type": "url",
        "target": sample_url,
        "status": "Success",
        "level": "malicious",
        "band": "Dangerous",
        "score": 9.2,
        "confidence": 90.0,
        "created_at": now_iso,
        "enrichment": {
            "source": "virustotal",
            "malicious_count": 16,
            "total": 90,
        },
        "summary": {
            "taxonomies": [
                {
                    "namespace": "VT",
                    "predicate": "GetReport",
                    "value": "16/90",
                    "level": "malicious",
                }
            ]
        },
        "taxonomy": {"level": "malicious"},
        "full": {
            "results": {
                "data": {
                    "id": "u-sample-id",
                    "type": "url",
                    "attributes": {
                        "url": sample_url,
                        "final_url": "https://login-check-example.test/auth/sso",
                        "jarm": "27d40d40d29d40d1dc42d43d00041d4689ee210389f4f6b4b5b1b93f92252d",
                        "redirection_chain": [
                            "https://portal-redirect.example.test/lure",
                            sample_url,
                        ],
                        "last_http_response_code": 200,
                        "last_http_response_headers": {
                            "Server": "nginx",
                            "Content-Type": "text/html; charset=utf-8",
                        },
                        "last_analysis_stats": {
                            "malicious": 16,
                            "suspicious": 2,
                            "harmless": 64,
                            "undetected": 8,
                        },
                    },
                }
            }
        },
    }
    ctx["analyzer_reports"] = [sample_urlscan, sample_vt]
    ctx["analyzers_by_name"] = {
        "Urlscan_io_Scan": [sample_urlscan],
        "VirusTotal_GetReport_3_1": [sample_vt],
    }

    ctx["comments"] = [
        {
            "id": 1,
            "author": "cert.analyst",
            "body": "Confirmed credential phishing campaign; domain queued for perimeter block.",
            "is_internal": False,
            "created_at": now_iso,
        }
    ]
    if elevated:
        ctx["comments"].append(
            {
                "id": 2,
                "author": "cert.analyst",
                "body": "Sample internal analyst note visible to elevated roles only.",
                "is_internal": True,
                "created_at": now_iso,
            }
        )
    assert_no_orm_instances(ctx)
    return ctx
