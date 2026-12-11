"""Hardened Jinja2 Markdown template engine and 3-tier TemplateResolver.

Security guarantees:
- `StrictMarkdownSandboxEnvironment(ImmutableSandboxedEnvironment)` blocks private/dunder
  attributes, collection mutations (`list.append`, `dict.update`), and unbounded `range()`.
- `ChainableUndefined` provides silent chaining on missing keys or `None` attributes.
- `validate_template_ast()` rejects `{% include %}`, `{% extends %}`, `{% import %}`,
  and `{% from ... import %}` directives as well as oversized templates (> 256 KiB).
- `TemplateResolver` resolves User (Option B) -> Global (Option A, strictly confined via
  `Path.resolve().is_relative_to(...)`) -> Built-in embedded `report.md.j2`, with optional
  fail-safe fallback on compilation/rendering errors.
"""
from __future__ import annotations

import functools
import hashlib
import json
import logging
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path
from typing import Any

from jinja2 import ChainableUndefined, Undefined, pass_environment
from jinja2.filters import do_attr
from jinja2.exceptions import SecurityError, TemplateError, TemplateSyntaxError
from jinja2.nodes import Const, Extends, FromImport, Getattr, Import, Include, Node
from jinja2.sandbox import ImmutableSandboxedEnvironment
from jinja2.utils import Namespace

from api.utils.case_report_context import (
    assert_no_orm_instances,
    build_markdown_template_context,
    sanitize_for_template,
)
from api.utils.case_report_model import CaseReport
from api.utils.report_facts import band_icon, iso_utc

logger = logging.getLogger(__name__)

MAX_TEMPLATE_BYTES = 256 * 1024  # 256 KiB ceiling for custom/global Jinja2 templates
MAX_RANGE_ITEMS = 1000
MAX_OUTPUT_BYTES = 2 * 1024 * 1024  # a rendered report larger than this is a runaway template
MAX_REPEAT_ITEMS = 100_000  # `"x" * n` / `[0] * n` result length
DEFAULT_CUSTOM_TEMPLATES_DIR = Path("/app/custom_templates")

_FORBIDDEN_AST_NODES: tuple[type[Node], ...] = (Include, Extends, Import, FromImport)

_SCHEME_HTTPS_RE = re.compile(r"\bhttps://", re.IGNORECASE)
_SCHEME_HTTP_RE = re.compile(r"\bhttp://", re.IGNORECASE)
_SCHEME_FTP_RE = re.compile(r"\bftp://", re.IGNORECASE)
_SCHEME_GENERIC_RE = re.compile(r"://")
_HOST_PORT_RE = re.compile(r"(?<=[A-Za-z0-9\]]):(?=\d{1,5}\b)")
_DOT_BETWEEN_TOKEN_RE = re.compile(r"(?<=[A-Za-z0-9_-])\.(?=[A-Za-z0-9_-])")


class TemplateSecurityError(SecurityError, ValueError):
    """Raised when a template violates AST, size, encoding, or path confinement rules."""


class TemplateResolutionError(RuntimeError):
    """Raised when a template source cannot be loaded and fallback is disabled."""


@dataclass(frozen=True)
class ResolvedTemplate:
    """Metadata and UTF-8 source of a resolved Jinja2 Markdown template."""

    source: str
    origin: str  # "user_custom" | "global_file" | "builtin_default" | "explicit_override"
    label: str
    sha256: str


def _unwrap_undefined(value: Any) -> Any:
    if isinstance(value, Undefined):
        return None
    return value


def _bounded_range(*args: int) -> range:
    r = range(*args)
    if len(r) > MAX_RANGE_ITEMS:
        raise TemplateSecurityError(
            f"range() size {len(r)} exceeds maximum allowed ({MAX_RANGE_ITEMS})"
        )
    return r


def defang_ioc(value: Any) -> str:
    """Defang URLs, domains, IPv4 addresses, ports, and email addresses for safe Markdown sharing."""
    val = _unwrap_undefined(value)
    if val is None:
        return ""
    text = " ".join(str(val).split())
    if not text:
        return ""
    text = _SCHEME_HTTPS_RE.sub("hxxps[:]//", text)
    text = _SCHEME_HTTP_RE.sub("hxxp[:]//", text)
    text = _SCHEME_FTP_RE.sub("fxp[:]//", text)
    text = _SCHEME_GENERIC_RE.sub("[:]//", text)
    text = text.replace("@", "[@]")
    text = _HOST_PORT_RE.sub("[:]", text)
    text = _DOT_BETWEEN_TOKEN_RE.sub("[.]", text)
    return text


def filter_md_text(value: Any) -> str:
    from api.utils.case_report_markdown import _text

    val = _unwrap_undefined(value)
    return _text("" if val is None else val)


def filter_md_code(value: Any) -> str:
    from api.utils.case_report_markdown import _code

    val = _unwrap_undefined(value)
    return _code("" if val is None else val)


def filter_md_table_code(value: Any) -> str:
    """Inline code span with pipes escaped for safe embedding inside Markdown tables."""
    return filter_md_code(value).replace("|", "\\|")


def filter_md_verdict(band: Any, confidence: Any = None) -> str:
    from api.utils.case_report_markdown import _verdict

    b = _unwrap_undefined(band)
    c = _unwrap_undefined(confidence)
    return _verdict(b, c)


def filter_default_dash(value: Any, placeholder: str = "—") -> Any:
    val = _unwrap_undefined(value)
    if val is None:
        return placeholder
    if isinstance(val, str) and not val.strip():
        return placeholder
    if isinstance(val, (list, tuple, dict, set)) and len(val) == 0:
        return placeholder
    return val


def filter_iso_dt(value: Any, default: str = "—") -> str:
    val = _unwrap_undefined(value)
    if val is None or val == "":
        return default
    if isinstance(val, datetime):
        return iso_utc(val) or val.isoformat()
    if isinstance(val, date):
        return val.isoformat()
    text = str(val).strip()
    return text if text else default


def filter_tojson_pretty(value: Any) -> str:
    val = _unwrap_undefined(value)
    safe_val = sanitize_for_template(val)
    return json.dumps(safe_val, indent=2, ensure_ascii=False, sort_keys=True)


def filter_band_icon(value: Any) -> str:
    return band_icon(_unwrap_undefined(value))


def filter_filesize(value: Any) -> str:
    val = _unwrap_undefined(value)
    try:
        num = float(val or 0)
    except (TypeError, ValueError):
        return "0 B"
    if num < 0:
        num = 0.0
    for unit in ("B", "KiB", "MiB", "GiB"):
        if num < 1024.0 or unit == "GiB":
            if unit == "B":
                return f"{int(num)} B"
            return f"{num:.1f} {unit}"
        num /= 1024.0
    return f"{num:.1f} GiB"


def filter_dig(value: Any, *path: Any, default: Any = None) -> Any:
    """Safely traverse nested `dict`/`Mapping` and `list`/`tuple` containers.

    - Returns `default` (default `None`) whenever an intermediate or final step
      is `None`, `Undefined`, missing, of the wrong container type, or out of bounds.
    - Permits single-underscore keys (such as `"_id"` in UrlScan/MISP payloads)
      strictly on pure `dict` objects (`type(cur) is dict`), never calling `getattr`.
    - Raises `TemplateSecurityError` immediately if any step starts with `"__"`.
    """
    fallback = _unwrap_undefined(default)
    unwrapped_steps: list[Any] = []
    for raw_step in path:
        step = _unwrap_undefined(raw_step)
        if isinstance(step, str) and step.startswith("__"):
            raise TemplateSecurityError(
                f"Access to dunder key {step!r} via dig() is forbidden."
            )
        unwrapped_steps.append(step)

    cur = _unwrap_undefined(value)
    if cur is None:
        return fallback

    for step in unwrapped_steps:
        if cur is None or step is None:
            return fallback
        if isinstance(step, int) and not isinstance(step, bool):
            if isinstance(cur, (list, tuple)):
                if -len(cur) <= step < len(cur):
                    cur = cur[step]
                else:
                    return fallback
            elif type(cur) is dict and step in cur:
                cur = cur[step]
            else:
                return fallback
        elif isinstance(step, str):
            if step.startswith("_"):
                if type(cur) is dict and step in cur:
                    cur = cur[step]
                else:
                    return fallback
            elif isinstance(cur, Mapping):
                if step in cur:
                    cur = cur[step]
                else:
                    return fallback
            elif (
                isinstance(cur, (list, tuple))
                and step not in ("", "-")
                and step.lstrip("-").isdigit()
            ):
                idx = int(step)
                if -len(cur) <= idx < len(cur):
                    cur = cur[idx]
                else:
                    return fallback
            else:
                return fallback
        else:
            return fallback
        cur = _unwrap_undefined(cur)

    return fallback if cur is None else cur


def filter_header_get(headers: Any, name: Any, default: Any = "") -> Any:
    """Case-insensitive HTTP header lookup on a `Mapping` or HAR/CDP `[{name, value}]` list."""
    fallback = _unwrap_undefined(default)
    hdrs = _unwrap_undefined(headers)
    key = _unwrap_undefined(name)
    if isinstance(key, str) and key.startswith("__"):
        raise TemplateSecurityError(
            f"Access to dunder key {key!r} via header_get() is forbidden."
        )
    if hdrs is None or not isinstance(key, str) or not key.strip():
        return fallback

    target = key.strip().lower()
    if isinstance(hdrs, Mapping):
        for k, v in hdrs.items():
            if isinstance(k, str) and k.strip().lower() == target:
                val = _unwrap_undefined(v)
                if val is None:
                    return fallback
                if isinstance(val, (list, tuple)):
                    parts = [
                        str(_unwrap_undefined(x))
                        for x in val
                        if _unwrap_undefined(x) is not None
                    ]
                    return ", ".join(parts) if parts else fallback
                return str(val)
        return fallback

    if isinstance(hdrs, (list, tuple)):
        for entry in hdrs:
            if not isinstance(entry, Mapping):
                continue
            raw_hname = entry.get("name") if "name" in entry else entry.get("key")
            if isinstance(raw_hname, str) and raw_hname.strip().lower() == target:
                val = _unwrap_undefined(entry.get("value"))
                if val is None:
                    return fallback
                return str(val)
        return fallback

    return fallback


@pass_environment
def filter_safe_attr(environment: StrictMarkdownSandboxEnvironment, obj: Any, name: str) -> Any:
    if isinstance(name, str) and name.startswith("_"):
        raise TemplateSecurityError(
            f"Access to private/dunder attribute {name!r} is forbidden."
        )
    return do_attr(environment, obj, name)


class StrictMarkdownSandboxEnvironment(ImmutableSandboxedEnvironment):
    """Hardened Jinja2 environment for untrusted or semi-trusted Markdown report templates."""

    def __init__(self, **kwargs: Any) -> None:
        kwargs.setdefault("undefined", ChainableUndefined)
        kwargs.setdefault("autoescape", False)
        kwargs.setdefault("trim_blocks", True)
        kwargs.setdefault("lstrip_blocks", True)
        kwargs.setdefault("keep_trailing_newline", True)
        # Never attach a filesystem/package loader: templates are compiled from strings only.
        kwargs["loader"] = None
        super().__init__(**kwargs)

        # Restrict globals to safe deterministic helpers only (`range` bounded + `namespace`).
        self.globals = {
            "range": _bounded_range,
            "namespace": Namespace,
        }

        self.filters.update(
            {
                "attr": filter_safe_attr,
                "md_text": filter_md_text,
                "md_code": filter_md_code,
                "md_table_code": filter_md_table_code,
                "md_verdict": filter_md_verdict,
                "defang": defang_ioc,
                "default_dash": filter_default_dash,
                "iso_dt": filter_iso_dt,
                "tojson_pretty": filter_tojson_pretty,
                "band_icon": filter_band_icon,
                "filesize": filter_filesize,
                "dig": filter_dig,
                "header_get": filter_header_get,
            }
        )

    intercepted_binops = frozenset({"*"})

    def call_binop(self, context: Any, operator: str, left: Any, right: Any) -> Any:
        if operator == "*":
            for seq, n in ((left, right), (right, left)):
                if isinstance(seq, (str, bytes, list, tuple)) and isinstance(n, int):
                    if len(seq) * max(n, 0) > MAX_REPEAT_ITEMS:
                        raise TemplateSecurityError(
                            f"Repeating a sequence beyond {MAX_REPEAT_ITEMS} items is forbidden."
                        )
        return super().call_binop(context, operator, left, right)

    def is_safe_attribute(self, obj: Any, attr: str, value: Any) -> bool:
        if not isinstance(attr, str) or attr.startswith("_"):
            return False
        return super().is_safe_attribute(obj, attr, value)

    def unsafe_undefined(self, obj: Any, attribute: str) -> Undefined:
        raise TemplateSecurityError(
            f"Access to unsafe or private attribute {attribute!r} on {type(obj).__name__} is forbidden."
        )

    def getattr(self, obj: Any, attribute: str) -> Any:
        if isinstance(attribute, str) and attribute.startswith("_"):
            raise TemplateSecurityError(
                f"Access to private/dunder attribute {attribute!r} is forbidden."
            )
        return super().getattr(obj, attribute)

    def getitem(self, obj: Any, argument: Any) -> Any:
        if isinstance(argument, str) and argument.startswith("_"):
            raise TemplateSecurityError(
                f"Access to private/dunder member {argument!r} is forbidden."
            )
        return super().getitem(obj, argument)

    def is_safe_callable(self, obj: Any) -> bool:
        if obj is Namespace:
            return True
        if isinstance(obj, type):
            return False
        name = getattr(obj, "__name__", "")
        if isinstance(name, str) and name.startswith("_") and obj is not _bounded_range:
            return False
        return super().is_safe_callable(obj)


@functools.lru_cache(maxsize=1)
def get_markdown_jinja_env() -> StrictMarkdownSandboxEnvironment:
    """Return the shared singleton `StrictMarkdownSandboxEnvironment`."""
    return StrictMarkdownSandboxEnvironment()


def validate_template_ast(
    source: str,
    *,
    env: StrictMarkdownSandboxEnvironment | None = None,
    max_bytes: int = MAX_TEMPLATE_BYTES,
) -> Node:
    """Validate template byte size, null-byte absence, syntax, and forbidden AST nodes."""
    if not isinstance(source, str):
        raise TemplateSecurityError("Template source must be a UTF-8 string.")
    if "\x00" in source:
        raise TemplateSecurityError("Template source must not contain NUL bytes.")
    encoded_len = len(source.encode("utf-8"))
    if encoded_len > max_bytes:
        raise TemplateSecurityError(
            f"Template size ({encoded_len} bytes) exceeds maximum allowed ({max_bytes} bytes)."
        )

    active_env = env or get_markdown_jinja_env()
    ast = active_env.parse(source)
    for node in ast.find_all(_FORBIDDEN_AST_NODES):
        raise TemplateSecurityError(
            f"Forbidden Jinja2 tag '{type(node).__name__}' at line {getattr(node, 'lineno', '?')}: "
            "external template inclusion and inheritance are disabled."
        )
    for attr_node in ast.find_all(Getattr):
        if isinstance(attr_node.attr, str) and attr_node.attr.startswith("_"):
            raise TemplateSecurityError(
                f"Forbidden private/dunder attribute '{attr_node.attr}' at line {getattr(attr_node, 'lineno', '?')}."
            )
    return ast


def _builtin_template_path() -> Path:
    try:
        from django.conf import settings

        if getattr(settings, "configured", False) and hasattr(settings, "FILES_BASE_DIR"):
            candidate = Path(settings.FILES_BASE_DIR) / "templates" / "case_report" / "report.md.j2"
            if candidate.is_file():
                return candidate
    except Exception:
        pass
    return Path(__file__).resolve().parents[2] / "templates" / "case_report" / "report.md.j2"


@functools.lru_cache(maxsize=4)
def _read_builtin_template_cached(path_str: str) -> ResolvedTemplate:
    path = Path(path_str)
    raw = path.read_bytes()
    text = raw.decode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()
    return ResolvedTemplate(
        source=text,
        origin="builtin_default",
        label="templates/case_report/report.md.j2",
        sha256=digest,
    )


def load_builtin_default_template() -> ResolvedTemplate:
    path = _builtin_template_path()
    return _read_builtin_template_cached(str(path))


def _allowed_custom_templates_dir() -> Path:
    try:
        from django.conf import settings

        if getattr(settings, "configured", False):
            configured = getattr(settings, "CUSTOM_TEMPLATES_DIR", None)
            if configured:
                return Path(configured)
    except Exception:
        pass
    return DEFAULT_CUSTOM_TEMPLATES_DIR


def _read_markdown_report_config(explicit_config: Mapping[str, Any] | None = None) -> dict[str, Any]:
    if isinstance(explicit_config, Mapping):
        return dict(explicit_config)
    try:
        from settings.config import get_section

        data = get_section("integrations.markdown_report")
        if isinstance(data, Mapping):
            return dict(data)
    except (Exception, AssertionError):
        pass
    try:
        from suspicious._config_common import settings_get

        fallback = settings_get("integrations.markdown_report", {})
        if isinstance(fallback, Mapping):
            return dict(fallback)
    except Exception:
        pass
    return {}


def load_confined_global_template(
    raw_path: str | Path,
    *,
    allowed_root: Path | None = None,
    max_bytes: int = MAX_TEMPLATE_BYTES,
) -> ResolvedTemplate:
    """Load Option A global template strictly confined inside `allowed_root`."""
    raw_str = str(raw_path or "").strip()
    if not raw_str or "\x00" in raw_str:
        raise TemplateSecurityError("Invalid global template path.")

    base_dir = (allowed_root or _allowed_custom_templates_dir()).resolve()
    candidate_input = Path(raw_str)
    if not candidate_input.is_absolute():
        candidate = (base_dir / candidate_input).resolve()
    else:
        candidate = candidate_input.resolve()

    if not candidate.is_relative_to(base_dir):
        raise TemplateSecurityError(
            f"Global template path {raw_str!r} escapes allowed directory {str(base_dir)!r}."
        )
    if not candidate.is_file():
        raise TemplateResolutionError(f"Global template file does not exist: {candidate}")

    size = candidate.stat().st_size
    if size > max_bytes:
        raise TemplateSecurityError(
            f"Global template {candidate} ({size} bytes) exceeds limit ({max_bytes} bytes)."
        )

    raw_bytes = candidate.read_bytes()
    if len(raw_bytes) > max_bytes:
        raise TemplateSecurityError(
            f"Global template {candidate} ({len(raw_bytes)} bytes) exceeds limit ({max_bytes} bytes)."
        )
    try:
        source = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise TemplateSecurityError(f"Global template {candidate} is not valid UTF-8.") from exc

    digest = hashlib.sha256(raw_bytes).hexdigest()
    rel_label = str(candidate.relative_to(base_dir))
    return ResolvedTemplate(
        source=source,
        origin="global_file",
        label=rel_label,
        sha256=digest,
    )


class TemplateResolver:
    """3-tier template resolution chain: User (Option B) -> Global (Option A) -> Built-in."""

    def __init__(
        self,
        *,
        config: Mapping[str, Any] | None = None,
        allowed_global_dir: Path | None = None,
    ) -> None:
        self.config = _read_markdown_report_config(config)
        self.allowed_global_dir = allowed_global_dir

    def iter_candidates(
        self,
        *,
        viewer: Any = None,
        allow_user_override: bool = True,
        template_override: str | None = None,
        fallback_on_error: bool = True,
    ) -> list[ResolvedTemplate]:
        """Return ordered candidate `ResolvedTemplate` objects from highest to lowest priority."""
        if template_override is not None:
            raw_bytes = template_override.encode("utf-8")
            return [
                ResolvedTemplate(
                    source=template_override,
                    origin="explicit_override",
                    label="inline_override",
                    sha256=hashlib.sha256(raw_bytes).hexdigest(),
                )
            ]

        candidates: list[ResolvedTemplate] = []

        # Tier 1: Option B - Active per-user template stored in ObjectStore (`suspicious-templates`)
        user_id = getattr(viewer, "pk", None) if viewer is not None else None
        is_auth = bool(getattr(viewer, "is_authenticated", False)) if viewer is not None else False
        if allow_user_override and is_auth and user_id is not None:
            try:
                from profiles.models import UserReportTemplate
                from profiles.profiles_utils.template_storage import load_user_template

                ut = UserReportTemplate.objects.filter(user_id=user_id, is_active=True).first()
                if ut is not None and ut.object_key:
                    src = load_user_template(user_id, ut.object_key)
                    candidates.append(
                        ResolvedTemplate(
                            source=src,
                            origin="user_custom",
                            label=ut.name or ut.object_key,
                            sha256=hashlib.sha256(src.encode("utf-8")).hexdigest(),
                        )
                    )
            except Exception as exc:
                if not fallback_on_error:
                    raise
                logger.warning(
                    "markdown_report: failed to load user template for user_id=%s (%s); falling back.",
                    user_id,
                    exc,
                )

        # Tier 2: Option A - Global configured template path confined under `/app/custom_templates`
        global_path = str(self.config.get("default_template_path") or "").strip()
        if global_path:
            try:
                candidates.append(
                    load_confined_global_template(
                        global_path,
                        allowed_root=self.allowed_global_dir,
                    )
                )
            except Exception as exc:
                if not fallback_on_error:
                    raise
                logger.warning(
                    "markdown_report: failed to load global template %r (%s); falling back to built-in.",
                    global_path,
                    exc,
                )

        # Tier 3: Built-in embedded template (`templates/case_report/report.md.j2`)
        candidates.append(load_builtin_default_template())
        return candidates

    def resolve(
        self,
        *,
        viewer: Any = None,
        allow_user_override: bool = True,
        template_override: str | None = None,
        fallback_on_error: bool = True,
    ) -> ResolvedTemplate:
        """Return the highest-priority valid template (checking AST before returning)."""
        env = get_markdown_jinja_env()
        candidates = self.iter_candidates(
            viewer=viewer,
            allow_user_override=allow_user_override,
            template_override=template_override,
            fallback_on_error=fallback_on_error,
        )
        last_exc: Exception | None = None
        for idx, candidate in enumerate(candidates):
            is_last = idx == len(candidates) - 1
            try:
                validate_template_ast(candidate.source, env=env)
                return candidate
            except Exception as exc:
                last_exc = exc
                if not fallback_on_error or is_last or candidate.origin == "builtin_default":
                    raise
                logger.warning(
                    "markdown_report: template %s (%s) failed AST validation (%s); falling back.",
                    candidate.origin,
                    candidate.label,
                    exc,
                )
        if last_exc is not None:
            raise last_exc
        return load_builtin_default_template()


def _render_bounded(compiled: Any, ctx: Mapping[str, Any]) -> str:
    """Render, stopping a runaway template once its output passes MAX_OUTPUT_BYTES."""
    parts: list[str] = []
    size = 0
    for chunk in compiled.generate(**ctx):
        size += len(chunk)
        if size > MAX_OUTPUT_BYTES:
            raise TemplateSecurityError(
                f"Rendered report exceeds {MAX_OUTPUT_BYTES} bytes."
            )
        parts.append(chunk)
    return "".join(parts)


def render_template_string(
    template_source: str,
    context: Mapping[str, Any],
    *,
    env: StrictMarkdownSandboxEnvironment | None = None,
) -> str:
    """Validate and render a raw Jinja2 Markdown string against an ORM-free context."""
    active_env = env or get_markdown_jinja_env()
    ctx_dict = dict(context)
    assert_no_orm_instances(ctx_dict)
    validate_template_ast(template_source, env=active_env)
    compiled = active_env.from_string(template_source)
    return _render_bounded(compiled, ctx_dict)


def render_case_report_markdown(
    case: Any,
    report: CaseReport,
    *,
    viewer: Any = None,
    elevated: bool | None = None,
    allow_user_override: bool = True,
    template_override: str | None = None,
    config: Mapping[str, Any] | None = None,
    allowed_global_dir: Path | None = None,
    fallback_on_error: bool = True,
) -> tuple[str, ResolvedTemplate]:
    """Resolve the active template tier, build sanitized context, and render Markdown.

    When `fallback_on_error=True`, any AST/syntax/sandbox/runtime error raised by a
    custom user template or a global template logs a warning and falls back to the
    next lower tier so case report generation is never blocked by a broken template.
    """
    env = get_markdown_jinja_env()
    resolver = TemplateResolver(config=config, allowed_global_dir=allowed_global_dir)
    candidates = resolver.iter_candidates(
        viewer=viewer,
        allow_user_override=allow_user_override,
        template_override=template_override,
        fallback_on_error=fallback_on_error,
    )

    last_error: Exception | None = None
    for idx, candidate in enumerate(candidates):
        is_last = idx == len(candidates) - 1
        try:
            validate_template_ast(candidate.source, env=env)
            ctx = build_markdown_template_context(
                case,
                report,
                viewer=viewer,
                elevated=elevated,
                template_source=candidate.origin,
                config=resolver.config,
            )
            compiled = env.from_string(candidate.source)
            rendered = _render_bounded(compiled, ctx)
            return rendered, candidate
        except (TemplateSecurityError, TemplateSyntaxError, TemplateError, Exception) as exc:
            last_error = exc
            if not fallback_on_error or is_last or candidate.origin == "builtin_default":
                raise
            logger.warning(
                "markdown_report: rendering failed with %s (%s): %s; falling back to next tier.",
                candidate.origin,
                candidate.label,
                exc,
            )

    if last_error is not None:
        raise last_error
    builtin = load_builtin_default_template()
    ctx = build_markdown_template_context(
        case,
        report,
        viewer=viewer,
        elevated=elevated,
        template_source=builtin.origin,
        config=resolver.config,
    )
    return render_template_string(builtin.source, ctx, env=env), builtin
