"""What the Settings page changes for object storage: ``storage.provider``, ``storage.s3`` and ``storage.gcs``.

A save is tried on the typed values first. It writes a stamp, at which every process rebuilds its
client (``common.storage.registry``)."""
from __future__ import annotations

import json
import os
import re

from django.conf import settings as django_settings
from django.db import transaction
from django.utils import timezone

from common import branding
from common.storage.buckets import DEFAULTS, bucket_name, feeder_bucket
from common.storage.registry import StorageConfigError, build, configured_provider_name
from settings import page_values, storage_status
from settings.config import SECRET_FIELDS, _scope_for_section, get_section, invalidate_cache, plain_section
from settings.models import RuntimeConfig, SettingChange
from suspicious._config_common import settings_get
from suspicious.secrets import _fernet, _prefer_settings, set_secret

BUCKET_KEYS = storage_status.BUCKET_KEYS
_BUCKET_NAME = re.compile(r"[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]")
_HOST = re.compile(r"[A-Za-z0-9.-]+(:\d{1,5})?")
FIELDS = {
    "s3": ("endpoint", "secure", "region", "credentials", "access_key", "public_endpoint", "public_secure"),
    "gcs": ("project", "location", "credentials", "universe_domain", "signing_service_account_email"),
}
SECRETS = {"s3": "secret_key", "gcs": "service_account_json"}
FLAGS = ("secure", "public_secure")
CHOICES = {"s3": ("keys", "platform"), "gcs": ("adc", "service_account")}
MOVED = ("Existing mails, attachments, reports and avatars, and reports not yet analyzed, stay where they are "
         "now and will not be found unless you copy them there yourself.")


class NeedsConfirmation(Exception):
    pass


class TestFailed(Exception):
    def __init__(self, rows):
        super().__init__("The storage test failed. Nothing was saved.")
        self.rows = rows


def _on(value) -> bool:
    return str(value).strip().lower() in ("true", "1", "yes")


def _values(kind: str, section: dict) -> dict:
    shown = {field: str(section.get(field) or "") for field in FIELDS[kind]}
    shown["credentials"] = shown["credentials"].strip().lower() or CHOICES[kind][0]
    if kind == "s3":
        shown["secure"] = _on(section.get("secure", False))
        shown["public_secure"] = _on(section.get("public_secure", shown["secure"]))
    return shown


def _bucket_names() -> dict:
    return {key: name for key, (_, name) in zip(BUCKET_KEYS, storage_status.bucket_rows())}


def _locked() -> list[str]:
    return [key for kind, (var, key, _) in DEFAULTS.items() if os.environ.get(var) or getattr(django_settings, var, None)]


def _bundle_host(provider: str, s3: dict, gcs: dict) -> str:
    """What AI_BUNDLE_HOSTS has to name: the host of the links the AI server is given."""
    if provider == "gcs":
        return f"storage.{gcs['universe_domain'] or 'googleapis.com'}:443"
    endpoint = s3["endpoint"]
    return endpoint if ":" in endpoint else f"{endpoint}:{443 if s3['secure'] else 80}"


def current() -> dict:
    """The page's values as the store would be built now, without the secrets."""
    provider = configured_provider_name()
    s3 = _values("s3", plain_section("storage.s3"))
    gcs = _values("gcs", plain_section("storage.gcs"))
    return {"provider": provider, "s3": s3, "gcs": gcs, "buckets": _bucket_names(), "locked": _locked(),
            "has_secret_key": bool(get_section("storage.s3").get("secret_key")),
            "has_service_account_json": bool(get_section("storage.gcs").get("service_account_json")),
            "can_save_secrets": bool(os.environ.get("VAULT_ADDR") or _fernet()),
            "bundle_host": _bundle_host(provider, s3, gcs)}


def _text(label: str, value, limit: int = 2000) -> str:
    if not isinstance(value, str) or "\r" in value or "\n" in value or len(value) > limit:
        raise ValueError(f"{label}: enter one line of text.")
    return value.strip()


def _changes(kind: str, sent, now: dict) -> dict:
    """The fields of ``sent`` that differ from ``now``, validated."""
    if not isinstance(sent, dict) or set(sent) - set(FIELDS[kind]) - {SECRETS[kind]}:
        raise ValueError("Unknown field.")
    changed = {}
    for field, value in sent.items():
        if field == SECRETS[kind]:
            continue
        label = field.replace("_", " ").capitalize()
        if field in FLAGS:
            if not isinstance(value, bool):
                raise ValueError(f"{label}: choose yes or no.")
        else:
            value = _text(label, value)
        if value == now[field]:
            continue
        if field == "credentials" and value not in CHOICES[kind]:
            raise ValueError(f"{label}: choose {' or '.join(CHOICES[kind])}.")
        if field in ("endpoint", "public_endpoint", "universe_domain") and value and not _HOST.fullmatch(value):
            raise ValueError(f"{label}: enter a host name, with :port if needed, without https://.")
        changed[field] = value
    return changed


def _secret(kind: str, sent: dict) -> str:
    typed = sent.get(SECRETS[kind]) or ""
    if not isinstance(typed, str) or len(typed) > 20_000:
        raise ValueError("Secret: too long.")
    return typed.strip()


def _check_s3(values: dict, typed: str, changed: dict) -> str:
    """The secret key to use. ValueError says what is missing."""
    if not values["endpoint"]:
        raise ValueError("Endpoint: needed.")
    if values["credentials"] == "platform":
        if not values["secure"] or (values["public_endpoint"] and not values["public_secure"]):
            raise ValueError("Platform identity needs TLS for the endpoint and for the signed-link address.")
        return ""
    if not values["access_key"]:
        raise ValueError("Access key: needed.")
    if typed:
        return typed
    # credentials too: the address may have been changed while no key was in use
    if {"endpoint", "public_endpoint", "credentials"} & set(changed):
        raise ValueError("Enter the secret key again: a saved one is never used for a new address or sign-in.")
    stored = get_section("storage.s3").get("secret_key") or ""
    if not stored:
        raise ValueError("Enter the secret key.")
    return stored


def _check_gcs(values: dict, typed: str) -> str:
    if values["credentials"] != "service_account":
        return ""
    key = typed or get_section("storage.gcs").get("service_account_json") or ""
    try:
        info = key if isinstance(key, dict) else json.loads(key)
        info["client_email"], info["private_key"]
    except (ValueError, TypeError, KeyError):
        raise ValueError("Paste the service account key file: it is missing or not valid JSON.") from None
    return key


def _try(provider: str, cfg: dict, buckets: dict) -> None:
    try:
        store = build(provider, cfg, False)
        build(provider, cfg, True)  # the client that signs the links
    except StorageConfigError as exc:
        raise ValueError(str(exc)) from None
    except Exception as exc:  # noqa: BLE001  # the class only: the message could repeat a key
        raise ValueError(f"The storage client could not be set up ({type(exc).__name__}).") from None
    feeder = buckets["feeder_bucket"]
    listed = storage_status.bucket_rows(buckets)
    rows = storage_status.run(store, listed, feeder)
    if not any(row["result"] in ("ok", "failed") for row in rows):
        # nothing was written, read or signed: a wrong address can answer "no such bucket" to everything
        try:
            store.ensure_bucket(feeder)
        except Exception as exc:  # noqa: BLE001
            rows[0] = {**rows[0], "result": "failed", "detail": "the bucket is missing and could not be created"}
            raise TestFailed(rows) from exc
        rows = storage_status.run(store, listed, feeder)
    if any(row["result"] in ("failed", "skipped") for row in rows):
        raise TestFailed(rows)


def _plain(section: str) -> dict:
    """The section as stored, without any secret: settings.json and .env put theirs in it."""
    return {k: v for k, v in plain_section(section).items() if k not in SECRET_FIELDS.get(section, ())}


def _write(key: str, value, before=None) -> None:
    row = RuntimeConfig.objects.filter(key=key).order_by("-id").first()
    marks = page_values.record(row.page_values if row else {}, before, value) if before is not None else {}
    RuntimeConfig.objects.update_or_create(scope=_scope_for_section(key), key=key,
                                           defaults={"value": value, "page_values": marks})
    transaction.on_commit(lambda: invalidate_cache(key))


def save(sent: dict, user) -> None:
    """Validate, try and keep. ValueError, NeedsConfirmation and TestFailed leave everything as it was;
    a secret store error is raised as it is."""
    if not isinstance(sent, dict) or set(sent) - {"provider", "s3", "gcs", "buckets", "confirm"}:
        raise ValueError("Unknown field.")
    now = current()
    provider = sent.get("provider", now["provider"])
    if provider not in CHOICES:
        raise ValueError("Provider: choose s3 or gcs.")

    sent_kind = sent.get(provider) or {}
    changed = _changes(provider, sent_kind, now[provider])
    typed = _secret(provider, sent_kind)
    values = {**now[provider], **changed}
    if values["credentials"] != ("keys" if provider == "s3" else "service_account"):
        typed = ""  # not used by this sign-in mode, so not tried and not kept
    if typed and _prefer_settings() and settings_get(f"storage.{provider}.{SECRETS[provider]}", ""):
        raise ValueError("SECRETS_PREFER_SETTINGS is set, so the key in settings.json wins over one typed here. "
                         "Change it there, or unset that variable.")
    if provider == "s3" and values["credentials"] == "platform" and not values["public_endpoint"] \
            and values["public_secure"] != values["secure"]:
        changed["public_secure"] = values["public_secure"] = values["secure"]  # the page hides this switch

    names = sent.get("buckets") or {}
    if not isinstance(names, dict) or set(names) - set(BUCKET_KEYS):
        raise ValueError("Unknown field.")
    renamed = {key: name for key, name in names.items() if name != now["buckets"][key]}
    for key, name in renamed.items():
        if key in now["locked"]:
            raise ValueError(f"The bucket name {key} is set by an environment variable.")
        if not isinstance(name, str) or not _BUCKET_NAME.fullmatch(name):
            raise ValueError(f"Bucket name {key}: 3 to 63 lowercase letters, digits, dots, dashes or underscores.")
    buckets = {**now["buckets"], **renamed}
    rows = storage_status.bucket_rows(buckets)  # with the report bucket, which the page does not set
    for key, name in renamed.items():
        if [other for _, other in rows].count(name) > 1:  # the preview cleanup deletes every old object of its bucket
            raise ValueError(f"Bucket name {key}: two purposes cannot use the same bucket.")

    secret = _check_s3(values, typed, changed) if provider == "s3" else _check_gcs(values, typed)
    places = {"s3": ("endpoint",), "gcs": ("universe_domain", "project")}[provider]
    moved = provider != now["provider"] or renamed or set(places) & set(changed)
    if moved and sent.get("confirm") is not True:
        raise NeedsConfirmation(MOVED)

    section = f"storage.{provider}"
    _try(provider, {**plain_section(section), **changed, **({SECRETS[provider]: secret} if secret else {})}, buckets)

    with transaction.atomic():
        before = {name: _plain(name) for name in ("storage.s3", "storage.gcs")}
        after = {name: dict(value) for name, value in before.items()}
        after[section].update(changed)
        after["storage.s3"].update(renamed)
        if typed and provider == "s3":  # the address it was typed for: get_section gives it to no other
            after["storage.s3"]["secret_server"] = values["endpoint"]
        for name in ("storage.s3", "storage.gcs"):
            if after[name] != before[name]:
                _write(name, after[name], before[name])
        if provider != now["provider"]:  # else settings.json and STORAGE_PROVIDER keep deciding
            _write("storage.provider", provider)
        SettingChange.objects.create(
            key="storage", user=user,
            old_value={"provider": now["provider"], **{k: now[provider][k] for k in changed},
                       **{k: now["buckets"][k] for k in renamed}},
            new_value={"provider": provider, **changed, **renamed, "secret_changed": bool(typed)})
        if typed:
            set_secret(f"integrations.storage.{provider}_{SECRETS[provider]}", typed)
        _write("storage.saved", timezone.now().isoformat())
