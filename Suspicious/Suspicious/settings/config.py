"""Runtime-config accessor: Redis cache -> DB -> settings.json -> default.

``get_config`` resolves a single dotted key. ``get_section`` returns a whole
section dict with non-secret fields from the runtime tier (DB/json) and
secret fields overlaid from Vault, preserving the dict shape that call sites
already expect.
"""
from __future__ import annotations

import logging
from typing import Any

from django.core.cache import cache
from django.db import DatabaseError

from suspicious._config_common import settings_get
from suspicious.secrets import _prefer_settings, get_secret

logger = logging.getLogger("settings.config")

_CACHE_PREFIX = "runtimeconfig:"
_CACHE_TTL = 60
_SENTINEL_MISS = "__miss__"
_CACHE_NOT_SET = object()

SECRET_FIELDS: dict[str, tuple[str, ...]] = {
    "app": ("secret_key",),
    "database": ("password",),
    "integrations.cortex": ("api_key", "webhook_secret"),
    "integrations.chromadb": ("token",),
    "integrations.thehive": ("api_key",),
    "integrations.misp.instances.primary": ("api_key",),
    "integrations.misp.instances.secondary": ("api_key",),
    "integrations.watcher": ("api_key",),
    "storage.s3": ("secret_key",),
    "storage.gcs": ("service_account_json",),
    "authentication.ldap": ("bind_password",),
    "authentication.oidc": ("client_secret",),
    "email.smtp": ("password",),
}

SCOPE_SECTIONS: dict[str, list[str]] = {
    "shared": [
        "storage.s3", "email.smtp", "email.content", "email.links",
        "email.socials", "branding",
    ],
    "backend": [
        "integrations.cortex", "integrations.thehive", "integrations.misp",
        "integrations.misp.instances.primary",
        "integrations.misp.instances.secondary", "integrations.watcher",
        "integrations.chromadb", "authentication.ldap", "authentication.oidc", "storage.gcs",
    ],
    "feeder": [],
}


def _scope_for_section(section: str) -> str:
    for scope, sections in SCOPE_SECTIONS.items():
        if section in sections:
            return scope
    return "backend"


def invalidate_cache(key: str) -> None:
    try:
        cache.delete(_CACHE_PREFIX + key)
    except Exception:  # noqa: BLE001  # (cache is non-critical for a write)
        logger.warning("cache unavailable invalidating runtime config '%s'", key)


def get_config(key: str, default: Any = None) -> Any:
    """Resolve one dotted runtime key. DB unreachable -> default + warning."""
    cache_key = _CACHE_PREFIX + key
    cached = cache.get(cache_key, _CACHE_NOT_SET)
    if cached is not _CACHE_NOT_SET:
        return default if cached == _SENTINEL_MISS else cached

    from settings.models import RuntimeConfig

    try:
        qs = RuntimeConfig.objects.filter(key=key)
        row = (
            qs.filter(scope=_scope_for_section(key)).order_by("-id").first()
            or qs.order_by("-id").first()
        )
    except DatabaseError:
        logger.warning("DB unreachable reading runtime config '%s'; using default", key)
        return default

    if row is not None:
        cache.set(cache_key, row.value, _CACHE_TTL)
        return row.value

    value = settings_get(key, _SENTINEL_MISS)
    if value is _SENTINEL_MISS or value is None:
        cache.set(cache_key, _SENTINEL_MISS, _CACHE_TTL)
        return default
    cache.set(cache_key, value, _CACHE_TTL)
    return value


# secrets saved under a new name since: the shipped Vault policy lets the backend write under integrations. only
MOVED_SECRETS = {"email.smtp.password": "integrations.smtp.password",
                 "authentication.ldap.bind_password": "integrations.ldap.bind_password",
                 "authentication.oidc.client_secret": "integrations.oidc.client_secret",
                 "storage.s3.secret_key": "integrations.storage.s3_secret_key",
                 "storage.gcs.service_account_json": "integrations.storage.gcs_service_account_json"}
# section -> (field holding the server a page-typed secret was typed for, field holding the server in use)
SECRET_SERVER = {"email.smtp": ("password_server", "server"),
                 "authentication.ldap": ("password_server", "server_uri"),
                 "authentication.oidc": ("secret_server", "server_url"),
                 "storage.s3": ("secret_server", "endpoint")}
EMAIL_SUBSECTIONS = ("smtp", "content", "links", "socials", "templates")


def plain_section(name: str) -> dict:
    """A section without its secrets read: cheap, and it cannot hang on the secret store."""
    base = get_config(name, default=None)
    if not isinstance(base, dict):
        base = settings_get(name, {}) or {}
    return dict(base)


def _moved_secret(name: str, field: str, moved: str, section: dict) -> str:
    """A secret that has a new place. One typed on the page is for the server it was typed for: after a deploy
    changes the server it is not used, and while the page's server is in use no other secret stands in for it."""
    key = f"{name}.{field}"
    if name not in SECRET_SERVER:  # not sent to an address the page can change: the new path, then the old
        return (settings_get(key, "") if _prefer_settings() else "") or get_secret(moved, fresh=True) \
            or get_secret(key, fresh=True) or settings_get(key, "")
    bound_field, server_field = SECRET_SERVER[name]
    bound = section.pop(bound_field, None)
    if name == "authentication.ldap" and not section.get("bind_dn"):
        return ""  # an anonymous bind sends none
    server = section.get(server_field)
    preferred = settings_get(key, "") if _prefer_settings() else ""
    # uncached: a secret cached before the server was changed must never reach the new server
    if bound is None:
        return preferred or get_secret(moved, fresh=True) or get_secret(key, fresh=True) or settings_get(key, "")
    if bound != server:
        return preferred or get_secret(key, fresh=True) or settings_get(key, "")
    if settings_get(f"{name}.{server_field}") != server:  # settings.json's secret is for another server
        return get_secret(moved, fresh=True) or ""
    return preferred or get_secret(moved, fresh=True) or get_secret(key, fresh=True) or settings_get(key, "")


def get_section(name: str) -> dict:
    """Return section ``name`` as a dict: non-secret fields from DB/json,
    secret fields overlaid from Vault. Shape matches settings.json.

    ``email`` also takes in what was saved for one of its subsections."""
    section = plain_section(name)
    if name == "email":
        for sub in EMAIL_SUBSECTIONS:
            saved = plain_section(f"email.{sub}")
            if saved:
                section[sub] = {**(section.get(sub) or {}), **saved}
        if "socials" in section:
            section["socials"] = {k: v for k, v in section["socials"].items() if v}
    elif name == "email.socials":
        section = {k: v for k, v in section.items() if v}
    for field in SECRET_FIELDS.get(name, ()):
        key = f"{name}.{field}"
        moved = MOVED_SECRETS.get(key)
        if moved:
            section[field] = _moved_secret(name, field, moved, section)
        else:
            section[field] = get_secret(key) or settings_get(key, "")
    return section


def _set_dotted(target: dict, dotted_key: str, value: Any) -> None:
    """Insert ``value`` into ``target`` at the nested location ``dotted_key``."""
    parts = dotted_key.split(".")
    node = target
    for part in parts[:-1]:
        node = node.setdefault(part, {})
    leaf = parts[-1]
    if isinstance(node.get(leaf), dict) and isinstance(value, dict):
        node[leaf].update(value)
    else:
        node[leaf] = value


def get_scope_config(scope: str) -> dict:
    """Assemble a scope's effective sections (its own + ``shared``) into one
    nested dict, secrets overlaid from Vault via get_section. Shape matches
    settings.json."""
    sections = list(SCOPE_SECTIONS.get("shared", []))
    if scope != "shared":
        sections += SCOPE_SECTIONS.get(scope, [])
    result: dict = {}
    for section in sections:
        value = get_section(section)
        if section.startswith("authentication."):  # nothing outside this process needs them
            value = {k: v for k, v in value.items() if k not in SECRET_FIELDS[section]}
        _set_dotted(result, section, value)
    return result
