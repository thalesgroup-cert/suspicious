"""Archival service for the built-in `markdown_report` connector.

Responsibilities:
- Deterministic SHA-256 `state_digest` over the finalised case state (lifecycle,
  verdict, score, observables, enrichments, RBAC-filtered comments, and resolved
  template SHA-256), decoupled from wall-clock generation timestamps.
- Object key construction and validation for `common.storage.get_store()` in the
  `suspicious-reports` bucket (`reports/cases/{case_id}/report-{case_id}.md`).
- Policy-driven template resolution (`use_case_owner_template`, `default_template_path`,
  `include_internal_comments` / `elevated_context`, `fallback_on_error`) and rendering
  through the shared `api.utils.case_report_jinja` engine.
- Atomic UTF-8 persistence in `ObjectStore` (`suspicious-reports`).
"""
from __future__ import annotations

import copy
import hashlib
import io
import json
import logging
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from common.storage import StoreError, get_store
from connectors.base import HealthStatus, valid_url
from settings.config import get_section

logger = logging.getLogger("connectors.contrib.markdown_report")

NAME = "markdown_report"
DEFAULT_REPORTS_BUCKET = "suspicious-reports"
DEFAULT_KEY_PREFIX = "reports/cases"
MAX_REMOTE_ID_LENGTH = 255

_SAFE_PREFIX_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9/_.-]{0,119}$")
_SAFE_OBJECT_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9/_.-]{0,180}\.md$")


@dataclass(frozen=True)
class GenerationPolicy:
    """Effective RBAC and template-resolution policy for headless archival."""

    viewer: Any
    allow_user_override: bool
    elevated: bool
    fallback_on_error: bool


@dataclass(frozen=True)
class GeneratedReportArtifact:
    """Rendered UTF-8 Markdown report ready for persistence in `ObjectStore`."""

    case_id: int
    bucket: str
    object_key: str
    state_digest: str
    remote_id: str
    template_origin: str
    template_sha256: str
    size_bytes: int
    markdown: str


def as_bool(value: Any, default: bool) -> bool:
    """Coerce bool-like config values consistently with other Suspicious connectors."""
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in ("false", "0", "no", "off"):
            return False
        if lowered in ("true", "1", "yes", "on"):
            return True
    return bool(value)


def validate_key_prefix(config: Mapping[str, Any] | None = None) -> str:
    """Validate and normalize `key_prefix` so `<object_key>#<sha256>` fits `ConnectorLink.remote_id`."""
    raw = (config or {}).get("key_prefix")
    if raw is None or str(raw).strip() == "":
        return DEFAULT_KEY_PREFIX
    cleaned = str(raw).strip().strip("/")
    if (
        not cleaned
        or ".." in cleaned
        or "\\" in cleaned
        or "\x00" in cleaned
        or "//" in cleaned
        or not _SAFE_PREFIX_RE.match(cleaned)
    ):
        raise ValueError(f"Invalid key_prefix {raw!r} for markdown_report connector.")
    return cleaned


def validate_bucket_name(bucket: str) -> str:
    cleaned = str(bucket or "").strip()
    if not cleaned or "/" in cleaned or "\\" in cleaned or ".." in cleaned or "\x00" in cleaned:
        raise ValueError(f"Invalid reports_bucket {bucket!r} for markdown_report connector.")
    return cleaned


def reports_bucket_name(config: Mapping[str, Any] | None = None) -> str:
    """Resolve target S3/ObjectStore bucket (`config` -> `storage.s3.reports_bucket` -> default)."""
    explicit = str((config or {}).get("reports_bucket") or "").strip()
    if explicit:
        return validate_bucket_name(explicit)
    try:
        from_s3 = (get_section("storage.s3") or {}).get("reports_bucket")
        if from_s3 and str(from_s3).strip():
            return validate_bucket_name(str(from_s3))
    except (Exception, AssertionError):
        pass
    return DEFAULT_REPORTS_BUCKET


def build_report_object_key(case_id: int, config: Mapping[str, Any] | None = None) -> str:
    """Build a deterministic, isolated ObjectStore key for `case_id`."""
    cid = int(case_id)
    if cid <= 0:
        raise ValueError(f"Invalid case_id {case_id!r} for report object key.")

    cfg = config or {}
    key_template = str(cfg.get("object_key_template") or "").strip()
    if key_template:
        rendered = key_template.format(case_id=cid).strip().lstrip("/")
    else:
        prefix = validate_key_prefix(cfg)
        rendered = f"{prefix}/{cid}/report-{cid}.md"

    if (
        ".." in rendered
        or "\\" in rendered
        or "\x00" in rendered
        or "//" in rendered
        or not _SAFE_OBJECT_KEY_RE.match(rendered)
    ):
        raise ValueError(f"Unsafe or malformed report object key: {rendered!r}")

    if len(rendered) + 1 + 64 > MAX_REMOTE_ID_LENGTH:
        raise ValueError(
            f"Report object key {rendered!r} exceeds maximum ConnectorLink remote_id budget."
        )
    return rendered


def format_remote_id(object_key: str, state_digest: str) -> str:
    """Compose `<object_key>#<state_digest>` stored in `ConnectorLink.remote_id`."""
    digest = str(state_digest or "").strip().lower()
    if len(digest) != 64:
        raise ValueError(f"Expected 64-char SHA-256 hex digest, got {state_digest!r}.")
    composite = f"{object_key}#{digest}"
    if len(composite) > MAX_REMOTE_ID_LENGTH:
        raise ValueError(
            f"Composite remote_id length ({len(composite)}) exceeds {MAX_REMOTE_ID_LENGTH}."
        )
    return composite


def parse_remote_id(remote_id: str) -> tuple[str, str]:
    """Split `<object_key>#<state_digest>` into `(object_key, state_digest)`."""
    raw = str(remote_id or "").strip()
    if "#" not in raw:
        return raw, ""
    object_key, _, digest = raw.rpartition("#")
    return object_key, digest


def resolve_generation_policy(
    case: Any,
    config: Mapping[str, Any] | None = None,
) -> GenerationPolicy:
    """Resolve RBAC elevation, owner-template opt-in, and fail-safe mode from connector config."""
    cfg = config or {}
    raw_owner_opt = cfg.get("use_case_owner_template")
    if raw_owner_opt is None or raw_owner_opt == "":
        raw_owner_opt = cfg.get("use_reporter_template")
    use_owner_template = as_bool(raw_owner_opt, False)

    viewer = getattr(case, "reporter", None) if (use_owner_template and case is not None) else None
    allow_user_override = bool(use_owner_template and viewer is not None)

    if cfg.get("include_internal_comments") not in (None, ""):
        elevated = as_bool(cfg.get("include_internal_comments"), True)
    elif cfg.get("elevated_context") not in (None, ""):
        elevated = as_bool(cfg.get("elevated_context"), True)
    else:
        elevated = True

    fallback_on_error = as_bool(cfg.get("fallback_on_error"), True)
    return GenerationPolicy(
        viewer=viewer,
        allow_user_override=allow_user_override,
        elevated=elevated,
        fallback_on_error=fallback_on_error,
    )


def compute_case_state_digest(
    case: Any,
    report: Any,
    *,
    resolved_template: Any,
    elevated: bool,
    viewer: Any = None,
    config: Mapping[str, Any] | None = None,
) -> str:
    """Compute a deterministic SHA-256 hex digest of the case's semantic report state.

    Excludes wall-clock generation timestamps (`report.generated`, `meta.generated_at`,
    `case.last_update`) so replayed Celery deliveries with identical case data and
    template source yield the exact same digest, whereas any change to verdict, score,
    observables, enrichments, AI assessment, visible comments, or resolved template
    produces a distinct digest.
    """
    from api.utils.case_report_context import (
        build_markdown_template_context,
        sanitize_for_template,
    )

    raw_ctx = build_markdown_template_context(
        case,
        report,
        viewer=viewer,
        elevated=elevated,
        template_source=getattr(resolved_template, "origin", "builtin_default"),
        config=config,
        include_analyzer_payloads=False,
    )
    raw_analyzer_reports = raw_ctx.get("analyzer_reports") or []
    analyzer_fingerprint = sorted(
        (
            [
                item.get("id"),
                item.get("cortex_job_id") or "",
                item.get("analyzer_name") or "",
                item.get("type") or "",
                item.get("target") or "",
                item.get("status") or "",
                item.get("level") or "",
                item.get("score"),
                item.get("confidence"),
            ]
            for item in raw_analyzer_reports
            if isinstance(item, Mapping)
        ),
        key=lambda row: (row[2], row[3], row[4], row[1], row[0] or 0),
    )

    ctx = {
        k: copy.deepcopy(v)
        for k, v in raw_ctx.items()
        if k not in ("analyzer_reports", "analyzers_by_name")
    }
    ctx.get("report", {}).pop("generated", None)
    ctx.get("meta", {}).pop("generated_at", None)
    ctx.get("case", {}).pop("last_update", None)

    snapshot = {
        "schema": 1,
        "elevated": bool(elevated),
        "template_origin": str(getattr(resolved_template, "origin", "") or ""),
        "template_sha256": str(getattr(resolved_template, "sha256", "") or ""),
        "verdict_rationale": sanitize_for_template(getattr(case, "verdict_rationale", None) or []),
        "verdict_explanation": sanitize_for_template(
            getattr(case, "verdict_explanation", None) or {}
        ),
        "analyzer_reports": analyzer_fingerprint,
        "context": ctx,
    }
    canonical = json.dumps(snapshot, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def report_object_exists(bucket: str, object_key: str) -> bool:
    """Return True if the archived Markdown report exists in `ObjectStore`."""
    try:
        info = get_store().stat(bucket, object_key)
        return info.size >= 0
    except StoreError as exc:
        if exc.code == "not_found":
            return False
        raise


def render_for_archival(
    case: Any,
    config: Mapping[str, Any] | None = None,
    *,
    now: datetime | None = None,
    allowed_global_dir: Path | None = None,
) -> GeneratedReportArtifact:
    """Validate config, build `CaseReport`, render Jinja2 Markdown, and compute `state_digest`."""
    from api.utils.case_report_jinja import render_case_report_markdown
    from api.utils.case_report_model import build_case_report

    cfg = dict(config or {})
    ui_base = str(cfg.get("ui_base_url") or "").strip()
    if ui_base and not valid_url(ui_base):
        raise ValueError("ui_base_url must be a valid http(s) URL without credentials.")

    bucket = reports_bucket_name(cfg)
    object_key = build_report_object_key(case.pk, cfg)
    policy = resolve_generation_policy(case, cfg)

    report = build_case_report(
        case,
        None,
        viewer=policy.viewer,
        elevated=policy.elevated,
        now=now,
    )
    markdown, resolved = render_case_report_markdown(
        case,
        report,
        viewer=policy.viewer,
        elevated=policy.elevated,
        allow_user_override=policy.allow_user_override,
        config=cfg,
        allowed_global_dir=allowed_global_dir,
        fallback_on_error=policy.fallback_on_error,
    )
    state_digest = compute_case_state_digest(
        case,
        report,
        resolved_template=resolved,
        elevated=policy.elevated,
        viewer=policy.viewer,
        config=cfg,
    )
    remote_id = format_remote_id(object_key, state_digest)
    encoded = markdown.encode("utf-8")

    return GeneratedReportArtifact(
        case_id=int(case.pk),
        bucket=bucket,
        object_key=object_key,
        state_digest=state_digest,
        remote_id=remote_id,
        template_origin=resolved.origin,
        template_sha256=resolved.sha256,
        size_bytes=len(encoded),
        markdown=markdown,
    )


def persist_report_artifact(artifact: GeneratedReportArtifact, *, case: Any = None) -> None:
    """Write the UTF-8 Markdown report atomically into `ObjectStore` (`suspicious-reports`)."""
    raw_bytes = artifact.markdown.encode("utf-8")
    metadata: dict[str, str] = {
        "case_id": str(artifact.case_id),
        "state_digest": artifact.state_digest,
        "template_origin": artifact.template_origin,
        "template_sha256": artifact.template_sha256,
    }
    if case is not None and getattr(case, "results", None):
        metadata["verdict"] = str(case.results)

    store = get_store()
    store.ensure_bucket(artifact.bucket)
    store.put(
        artifact.bucket,
        artifact.object_key,
        io.BytesIO(raw_bytes),
        length=len(raw_bytes),
        content_type="text/markdown; charset=utf-8",
        metadata=metadata,
    )


def read_stored_report(case_id: int, config: Mapping[str, Any] | None = None) -> str:
    """Read back an archived Markdown report from `suspicious-reports` as UTF-8 text."""
    bucket = reports_bucket_name(config)
    object_key = build_report_object_key(case_id, config)
    with get_store().open(bucket, object_key) as stream:
        return stream.read().decode("utf-8")


def check_health(
    config: Mapping[str, Any] | None = None,
    *,
    allowed_global_dir: Path | None = None,
) -> HealthStatus:
    """Non-raising health probe verifying config, templates, and ObjectStore connectivity."""
    from api.utils.case_report_jinja import (
        load_builtin_default_template,
        load_confined_global_template,
        validate_template_ast,
    )

    cfg = dict(config or {})
    try:
        bucket = reports_bucket_name(cfg)
        validate_key_prefix(cfg)
        ui_base = str(cfg.get("ui_base_url") or "").strip()
        if ui_base and not valid_url(ui_base):
            return HealthStatus(ok=False, detail="invalid ui_base_url")

        builtin = load_builtin_default_template()
        validate_template_ast(builtin.source)

        global_path = str(cfg.get("default_template_path") or "").strip()
        if global_path:
            global_tpl = load_confined_global_template(
                global_path,
                allowed_root=allowed_global_dir,
            )
            validate_template_ast(global_tpl.source)

        store_status = get_store().health()
        if not store_status.ok:
            return HealthStatus(
                ok=False,
                detail=f"object store unhealthy ({bucket}): {store_status.detail}",
            )
        tpl_label = f"global:{global_path}" if global_path else "builtin:report.md.j2"
        return HealthStatus(
            ok=True,
            detail=f"bucket={bucket}, template={tpl_label}, store={store_status.detail or 'ok'}",
        )
    except Exception as exc:  # noqa: BLE001 — health_check must never raise
        return HealthStatus(ok=False, detail=str(exc))
