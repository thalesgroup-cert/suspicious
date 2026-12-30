"""Django-free config helpers shared by the boot loader and the accessor.

Owns the single canonical settings-path env var and a dotted-path walk so
both ``suspicious.secrets`` (import-time, no Django) and ``settings.config``
(request-time) resolve config the same way.
"""
from __future__ import annotations

import json
import os
from functools import lru_cache
from typing import Any

CONFIG_PATH = os.environ.get("SUSPICIOUS_CONFIG_PATH", "/app/settings.json")

DEFAULTS_PATH = os.path.join(os.path.dirname(__file__), "defaults.json")

# environment variable (filled from deployment/.env) -> where it goes when settings.json does not say
_FROM_ENV = {
    "DJANGO_SECRET_KEY": "app.secret_key",
    "MYSQL_DATABASE": "database.name",
    "MYSQL_USER": "database.user",
    "MYSQL_PASSWORD": "database.password",
    "MINIO_ROOT_USER": "storage.s3.access_key",
    "MINIO_ROOT_PASSWORD": "storage.s3.secret_key",
}


def load_file() -> dict[str, Any]:
    """What settings.json holds; nothing when it is missing or empty."""
    try:
        with open(os.environ.get("SUSPICIOUS_CONFIG_PATH", "/app/settings.json"), encoding="utf-8") as fh:
            text = fh.read()
    except FileNotFoundError:
        return {}
    return json.loads(text) if text.strip() else {}


def _merge(under: dict, over: dict) -> dict:
    merged = dict(under)
    for key, value in over.items():
        both = isinstance(value, dict) and isinstance(merged.get(key), dict)
        merged[key] = _merge(merged[key], value) if both else value
    return merged


def load_shipped_defaults() -> dict[str, Any]:
    with open(DEFAULTS_PATH, encoding="utf-8") as fh:
        return json.load(fh)


def _defaults() -> dict[str, Any]:
    found = load_shipped_defaults()
    for variable, key in _FROM_ENV.items():
        if value := os.environ.get(variable):
            *path, leaf = key.split(".")
            node = found
            for part in path:
                node = node.setdefault(part, {})
            node[leaf] = value
    domain = os.environ.get("DOMAIN_CORP")
    found["email"]["links"]["submissions"] = f"https://{domain or 'localhost'}/submissions"
    if domain:
        found["app"]["allowed_hosts"].append(domain)
        found["app"]["csrf_trusted_origins"].append(f"https://{domain}")
    return found


def load_defaults() -> dict[str, Any]:
    """The shipped defaults with what the environment adds to them."""
    return _defaults()


@lru_cache(maxsize=1)
def load_settings() -> dict[str, Any]:
    """The configuration, cached. A settings.json with the secret key and the database account is a complete one
    and is read alone, as it always was. Otherwise the shipped defaults and the environment apply, and the file, if any,
    overrides them value by value."""
    file = load_file()
    complete = all(dotted_get(file, key) for key in ("app.secret_key", "database.name", "database.user",
                                                     "database.password"))
    return file if complete else _merge(_defaults(), file)


def dotted_get(data: dict, key: str, default: Any = None) -> Any:
    """Walk ``key`` ('a.b.c') through nested dicts; return default if absent."""
    node: Any = data
    for part in key.split("."):
        if not isinstance(node, dict) or part not in node:
            return default
        node = node[part]
    return node


def settings_get(key: str, default: Any = None) -> Any:
    """Dotted lookup against settings.json."""
    return dotted_get(load_settings(), key, default)
