"""What the Settings page changes for LDAP and OIDC sign-in, kept in the ``authentication`` sections."""
from __future__ import annotations

import ssl
from urllib.parse import urlsplit

import ldap
import ldap.filter
import requests
from django.core.cache import cache
from django.db import transaction

from profiles.profiles_utils.ldap import connection_options
from settings import page_values
from settings.config import SECRET_SERVER, plain_section, _scope_for_section, get_section, invalidate_cache
from settings.models import RuntimeConfig, SettingChange
from settings.outgoing_mail import _flag, _labelled, _text, _web
from suspicious.ca_file import ca_file
from suspicious.secrets import set_secret

STATUS_CACHE_KEY = "oidc:enabled"
DEFAULT_FILTER = "(uid=%(user)s)"
DEFAULT_SCOPES = "openid email profile"


def _ldap_uri(value) -> str:
    value = _text(value, limit=2000)
    parts = urlsplit(value)
    if value and (parts.scheme not in ("ldap", "ldaps") or not parts.netloc or " " in value):
        raise ValueError("enter an address starting with ldaps:// or ldap://")
    return value


def _filter(value) -> str:
    value = _text(value, required=True, limit=1000)
    try:
        filled = value % {"user": "x"}
    except (KeyError, TypeError, ValueError):
        filled = ""
    if "%(user)s" not in value or not filled.startswith("(") or filled.count("(") != filled.count(")"):
        raise ValueError("enter an LDAP filter that contains %(user)s, such as (uid=%(user)s)")
    return value


def _ca(value) -> str:
    if not isinstance(value, str) or len(value) > 100_000:
        raise ValueError("paste a certificate in PEM form")
    value = value.strip()
    if not value:
        return ""
    if "PRIVATE KEY" in value:
        raise ValueError("this holds a private key: paste the certificate only")
    try:
        ssl.create_default_context().load_verify_locations(cadata=value)
    except (ssl.SSLError, ValueError):
        raise ValueError("paste a certificate in PEM form") from None
    return value + "\n"


def _scopes(value) -> str:
    value = _text(value, required=True, limit=500)
    if "openid" not in value.split():
        raise ValueError("the list must include openid")
    return value


KINDS = {
    "ldap": {"fields": {"server_uri": _ldap_uri, "bind_dn": lambda v: _text(v, limit=1000),
                        "base_dn": lambda v: _text(v, limit=1000), "filter": _filter, "verify_ssl": _flag,
                        "ca_certificate": _ca},
             "secret": "bind_password", "has": "has_password",
             # a change to one of these sends the secret somewhere new, or checks it less
             "moves": ("server_uri", "bind_dn", "verify_ssl", "ca_certificate")},
    "oidc": {"fields": {"server_url": _web, "client_id": lambda v: _text(v, limit=500), "scopes": _scopes,
                        "redirect_uri": _web, "ca_certificate": _ca},
             "secret": "client_secret", "has": "has_secret",
             "moves": ("server_url", "client_id", "ca_certificate")},
}


def _section(kind: str) -> str:
    return f"authentication.{kind}"


def _values(kind: str, section: dict) -> dict:
    shown = {field: section.get(field) or "" for field in KINDS[kind]["fields"]}
    if kind == "ldap":
        shown["filter"] = shown["filter"] or DEFAULT_FILTER
        shown["verify_ssl"] = str(section.get("verify_ssl", True)).lower() not in ("false", "0", "no")
    else:
        shown["scopes"] = shown["scopes"] or DEFAULT_SCOPES
    return shown


def current() -> dict:
    """The page's values as sign-in would use them now, without the secrets."""
    shown = {}
    for kind, spec in KINDS.items():
        section = get_section(_section(kind))
        shown[kind] = {**_values(kind, section), spec["has"]: bool(section.get(spec["secret"]))}
    return shown


def _clean(kind: str, sent, now: dict) -> dict:
    """The fields of ``sent`` that differ from ``now``, validated. A value left as it is is not judged."""
    spec = KINDS[kind]
    if not isinstance(sent, dict):
        raise ValueError("Send an object.")
    changed = {}
    for field, value in sent.items():
        if field in (spec["secret"], spec["has"]):
            continue
        if field not in spec["fields"]:
            raise ValueError("Unknown field.")
        if value != now[field]:
            changed[field] = _labelled(field.replace("_", " "), spec["fields"][field], value)
    merged = {**now, **changed}
    if kind == "ldap" and changed and merged["server_uri"] and not merged["base_dn"]:
        raise ValueError("Base dn: needed to find accounts.")
    return changed


def _typed(kind: str, sent: dict) -> str:
    typed = sent.get(KINDS[kind]["secret"]) or ""
    if not isinstance(typed, str) or len(typed) > 4096:
        raise ValueError("Secret: too long.")
    return typed


def _secret_for(kind: str, sent: dict, now: dict, changed: dict) -> str:
    """The typed secret, else the stored one, which only goes where it already went. ValueError asks for it."""
    spec = KINDS[kind]
    typed = _typed(kind, sent)
    if typed:
        return typed
    merged = {**now, **changed}
    server = merged["server_uri" if kind == "ldap" else "server_url"]
    account = merged["bind_dn" if kind == "ldap" else "client_id"]
    if not server or not account:
        return ""  # off, or an anonymous bind
    stored = get_section(_section(kind)).get(spec["secret"]) or ""
    if not stored or any(field in changed for field in spec["moves"]):
        name = "bind password" if kind == "ldap" else "client secret"
        raise ValueError(f"Enter the {name} again: it is needed for a new server, account or certificate setting.")
    return stored


def save(sent: dict, user) -> None:
    """Validate and keep. ValueError says what is wrong; a secret store error is raised as it is."""
    if not isinstance(sent, dict) or set(sent) - set(KINDS):
        raise ValueError("Unknown field.")
    now = current()
    plan = []
    for kind, values in sent.items():
        changed = _clean(kind, values, now[kind])
        typed = _typed(kind, values)
        if typed or set(changed) & set(KINDS[kind]["moves"]):
            _secret_for(kind, values, now[kind], changed)
        if changed or typed:
            plan.append((kind, changed, typed))
    with transaction.atomic():
        for kind, changed, typed in plan:
            section, spec = _section(kind), KINDS[kind]
            before = {k: v for k, v in plain_section(section).items() if k != spec["secret"]}
            value = {**before, **changed}
            if typed:  # the server the secret was typed for: get_section gives it to no other
                bound, server = SECRET_SERVER[section]
                value[bound] = {**now[kind], **changed}[server]
            row = RuntimeConfig.objects.filter(key=section).order_by("-id").first()
            RuntimeConfig.objects.update_or_create(scope=_scope_for_section(section), key=section, defaults={
                "value": value,
                "page_values": page_values.record(row.page_values if row else {}, before, value)})
            SettingChange.objects.create(
                key=f"sign-in-{kind}", old_value={field: now[kind][field] for field in changed},
                new_value={**changed, "secret_changed": bool(typed)}, user=user)
            if typed:
                set_secret(f"integrations.{kind}.{spec['secret']}", typed)
            transaction.on_commit(lambda section=section: invalidate_cache(section))
        transaction.on_commit(lambda: cache.delete(STATUS_CACHE_KEY))


def _result(step: str = "", error: str = "") -> dict:
    return {"ok": not step, "step": step, "error": error}


def _check_ldap(values: dict, secret: str, username: str) -> dict:
    if not values["server_uri"] or not values["base_dn"]:
        raise ValueError("Enter the server and the base DN.")
    conn, step = None, "server"
    try:
        conn = ldap.initialize(values["server_uri"])
        for option, value in connection_options(values).items():
            conn.set_option(option, value)
        conn.simple_bind_s(values["bind_dn"], secret)
        step = "search"
        conn.search_s(values["base_dn"], ldap.SCOPE_BASE, "(objectClass=*)", ["1.1"])
        if username:
            step = "user"
            wanted = values["filter"] % {"user": ldap.filter.escape_filter_chars(username)}
            found = [dn for dn, _ in conn.search_s(values["base_dn"], ldap.SCOPE_SUBTREE, wanted, ["1.1"]) if dn]
            if len(found) != 1:
                return _result("user", "No account matches that username." if not found
                               else "More than one account matches that username.")
        return _result()
    except (ldap.SERVER_DOWN, ldap.TIMEOUT, ldap.CONNECT_ERROR):
        return _result("server", "The server could not be reached. Check the address, the port and the certificate.")
    except ldap.LDAPError:
        if step == "server":
            return _result("bind", "The server refused the bind account. Check its name and password.")
        return _result(step, {"search": "The base DN could not be read.",
                              "user": "The search for that username failed. Check the filter."}[step])
    finally:
        if conn is not None:
            try:
                conn.unbind_s()
            except ldap.LDAPError:
                pass


def _check_oidc(values: dict, secret: str, redirect_uri: str) -> dict:
    if not values["server_url"] or not values["client_id"]:
        raise ValueError("Enter the provider address and the client ID.")
    verify = ca_file(values["ca_certificate"]) if values["ca_certificate"] else True
    step = "provider"
    try:
        url = values["server_url"].rstrip("/") + "/.well-known/openid-configuration"
        document = requests.get(url, timeout=5, verify=verify).json()
        issuer, _, token_url, keys_url = (document[name] for name in (
            "issuer", "authorization_endpoint", "token_endpoint", "jwks_uri"))
        step = "keys"
        if not requests.get(keys_url, timeout=5, verify=verify).json()["keys"]:
            return _result(step, "The provider publishes no signing key.")
        step = "secret"
        # A made-up code: a provider refuses the client first, and the code only for a client it accepts.
        answer = requests.post(token_url, timeout=10, verify=verify, allow_redirects=False,
                               auth=(values["client_id"], secret),
                               data={"grant_type": "authorization_code", "code": "suspicious-settings-test",
                                     "redirect_uri": values["redirect_uri"] or redirect_uri,
                                     "client_id": values["client_id"]})
        if answer.status_code >= 500 or answer.status_code in (404, 405):
            return _result(step, "The token endpoint answered with an error.")
        if answer.status_code == 401 or answer.json().get("error") in ("invalid_client", "unauthorized_client"):
            return _result(step, "The provider refused the client ID or secret.")
        return _result()
    except Exception:  # noqa: BLE001  # the provider's words are not passed on
        return _result(step, {"provider": "The provider's configuration could not be read. Check the address and "
                                          "its certificate.",
                              "keys": "The provider's signing keys could not be read.",
                              "secret": "The token endpoint could not be asked."}[step])


def check(kind: str, sent: dict, redirect_uri: str) -> dict:
    """Try the page's values without saving them. ValueError says what is wrong in them."""
    if not isinstance(sent, dict) or not isinstance(sent.get(kind), dict):
        raise ValueError("Send an object.")
    now = current()[kind]
    changed = _clean(kind, sent[kind], now)
    secret = _secret_for(kind, sent[kind], now, changed)
    values = {**now, **changed}
    if kind == "ldap":
        username = sent.get("username") or ""
        if not isinstance(username, str) or len(username) > 256:
            raise ValueError("Username: too long.")
        return _check_ldap(values, secret, username.strip())
    return _check_oidc(values, secret, redirect_uri)
