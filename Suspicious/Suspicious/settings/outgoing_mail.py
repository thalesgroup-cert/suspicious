"""What the Settings page changes for outgoing mail, kept in the sections every sender already reads."""
from __future__ import annotations

import string
from urllib.parse import urlsplit

from django.core.exceptions import ValidationError
from django.core.validators import validate_email
from django.db import transaction

from score_process.score_utils.send_mail.models import EmailSubjectsConfig
from score_process.score_utils.send_mail.send_email_service import SendMailService
from settings import page_values
from settings.config import plain_section, _scope_for_section, get_section, invalidate_cache
from settings.models import RuntimeConfig, SettingChange
from suspicious.secrets import set_secret

PASSWORD_KEY = "integrations.smtp.password"  # noqa: S105  # the setting's name, not a password
SOCIALS = ("facebook", "twitter", "instagram", "linkedin", "youtube")
# subject line -> the placeholders the code fills in it
TEMPLATES = {"acknowledgement": (), "review": ("case_id", "result"), "final": ("case_id",),
             "reassessed": ("case_id", "result")}
TEXT_MAX = 200


def _text(value, *, required=False, limit=TEXT_MAX) -> str:
    if not isinstance(value, str) or "\r" in value or "\n" in value:
        raise ValueError("enter one line of text")
    value = value.strip()
    if len(value) > limit:
        raise ValueError(f"at most {limit} characters")
    if required and not value:
        raise ValueError("this cannot be empty")
    return value


def _address(value) -> str:
    value = _text(value, required=True, limit=320)
    try:
        validate_email(value)
    except ValidationError:
        raise ValueError("enter an e-mail address") from None
    return value


def _web(value, *, mail=False) -> str:
    value = _text(value, limit=2000)
    if not value:
        return value
    parts = urlsplit(value)
    ok = (parts.scheme in ("http", "https") and parts.netloc) or (mail and parts.scheme == "mailto" and parts.path)
    if not ok or " " in value:
        raise ValueError("enter an address starting with https://" + (" or mailto:" if mail else ""))
    return value


def _contact(value) -> str:
    return _web(value, mail=True)


def _server(value) -> str:
    value = _text(value, limit=253)
    if len(value.split()) > 1 or "/" in value:
        raise ValueError("enter a server name or address")
    return value


def _port(value) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= 65535:
        raise ValueError("enter a port from 1 to 65535")
    return value


def _flag(value) -> bool:
    if not isinstance(value, bool):
        raise ValueError("choose yes or no")
    return value


def _subject(name: str):
    allowed = TEMPLATES[name]

    def check(value) -> str:
        value = _text(value, required=True)
        try:
            used = [(field, spec, how) for _, field, spec, how in string.Formatter().parse(value) if field is not None]
        except ValueError:
            raise ValueError("a { or } is not closed") from None
        if allowed or used:
            for field, spec, how in used:
                if field not in allowed or spec or how:
                    names = ", ".join("{%s}" % a for a in allowed) or "no placeholder"
                    raise ValueError(f"only {names} can be used")
        return value

    return check


# page group -> (settings section, field -> validator)
GROUPS = {
    "smtp": ("email.smtp", {"server": _server, "port": _port, "tls": _flag,
                            "username": lambda v: _text(v, limit=320)}),
    "content": ("email.content", {"team_name": _text, "footer": _text, "global_domain": _text, "website": _web}),
    "templates": ("email.templates", {name: _subject(name) for name in TEMPLATES}),
    "links": ("email.links", {"submissions": _web, "glossary": _web, "security_contact": _contact,
                              "security_text": _text, "inquiry": _contact, "inquiry_text": _text}),
    "socials": ("email.socials", {name: _web for name in SOCIALS}),
}


def current() -> dict:
    """The page's values, as the senders would use them now."""
    email = get_section("email")
    smtp = email.get("smtp") or {}
    shown = {"sender": get_section("branding").get("contact_email") or "",
             "smtp": {"server": smtp.get("server") or "", "port": int(smtp.get("port") or 587),
                      "tls": bool(smtp.get("tls")), "username": smtp.get("username") or ""}}
    subjects = EmailSubjectsConfig(**{**dict.fromkeys(("acknowledgement", "review", "final"), ""),
                                      **(email.get("templates") or {})})
    shown["templates"] = {name: getattr(subjects, name) for name in TEMPLATES}
    for group in ("content", "links", "socials"):
        saved = email.get(group) or {}
        shown[group] = {field: saved.get(field) or "" for field in GROUPS[group][1]}
    return shown


def stored_password() -> str:
    return get_section("email.smtp").get("password") or ""


def clean(sent, now: dict) -> dict:
    """The fields of ``sent`` that differ from ``now``, validated. A value left as it is is not judged."""
    if not isinstance(sent, dict):
        raise ValueError("Send an object.")
    changed: dict = {}
    for group, values in sent.items():
        if group == "sender":
            if values != now["sender"]:
                changed["sender"] = _labelled("sender address", _address, values)
            continue
        if group not in GROUPS or not isinstance(values, dict):
            raise ValueError("Unknown field.")
        fields = GROUPS[group][1]
        for field, value in values.items():
            if group == "smtp" and field in ("password", "has_password"):
                continue
            if field not in fields:
                raise ValueError("Unknown field.")
            if value != now[group][field]:
                changed.setdefault(group, {})[field] = _labelled(field.replace("_", " "), fields[field], value)
    return changed


def _labelled(label: str, check, value):
    try:
        return check(value)
    except ValueError as exc:
        raise ValueError(f"{label.capitalize()}: {exc}.") from None


def password_for(sent: dict, now: dict, changed: dict) -> str:
    """The password to use with these values: the typed one, else the stored one, which only goes where it
    already went. ValueError asks for it."""
    smtp = sent.get("smtp") if isinstance(sent.get("smtp"), dict) else {}
    typed = smtp.get("password") or ""
    if not isinstance(typed, str) or len(typed) > 1024:
        raise ValueError("Password: too long.")
    if typed:
        return typed
    values = {**now["smtp"], **changed.get("smtp", {})}
    if not values["username"] or not values["server"]:
        return ""
    stored = stored_password()
    if not stored or changed.get("smtp"):
        raise ValueError("Enter the password: it is needed for a new server, port, STARTTLS or login.")
    return stored


def _need_sender(changed: dict, now: dict) -> None:
    """Mails cannot leave a server without a From address."""
    server = {**now["smtp"], **changed.get("smtp", {})}["server"]
    if server and not changed.get("sender", now["sender"]):
        raise ValueError("Sender address: needed to send mail.")


def save(sent: dict, user) -> None:
    """Validate and keep. ValueError says what is wrong; a secret store error is raised as it is."""
    now = current()
    changed = clean(sent, now)
    typed = bool(isinstance(sent.get("smtp"), dict) and sent["smtp"].get("password"))
    if typed or changed.get("smtp"):
        password_for(sent, now, changed)
        _need_sender(changed, now)
    if not changed and not typed:
        return
    sections = {GROUPS[g][0]: values for g, values in changed.items() if g != "sender"}
    if typed or changed.get("smtp"):
        # All four as shown: the senders do not agree on what a missing port or STARTTLS means.
        sections["email.smtp"] = {**now["smtp"], **changed.get("smtp", {})}
        if typed:  # the server the password was typed for: get_section gives it to no other
            sections["email.smtp"]["password_server"] = sections["email.smtp"]["server"]
    if "sender" in changed:
        sections["branding"] = {"contact_email": changed["sender"]}
    with transaction.atomic():
        for section, new in sections.items():
            before = {k: v for k, v in plain_section(section).items() if k != "password"}
            value = {**before, **new}
            row = RuntimeConfig.objects.filter(key=section).order_by("-id").first()
            RuntimeConfig.objects.update_or_create(scope=_scope_for_section(section), key=section, defaults={
                "value": value,
                "page_values": page_values.record(row.page_values if row else {}, before, value)})
            transaction.on_commit(lambda section=section: invalidate_cache(section))
        if typed:
            set_secret(PASSWORD_KEY, sent["smtp"]["password"])
        old = {g: ({f: now[g][f] for f in v} if isinstance(v, dict) else now[g]) for g, v in changed.items()}
        SettingChange.objects.create(key="outgoing-mail", old_value=old,
                                     new_value={**changed, "password_changed": typed}, user=user)


_SAID = {
    "connect": "The server could not be reached. Check the server name and the port.",
    "encryption": "The encrypted connection failed. Check that the server offers STARTTLS on this port.",
    "login": "The server refused the login. Check the login and the password.",
    "send": "The server refused the message. Check the sender address and what the account may send.",
}


def send_test(sent: dict, recipient: str) -> dict:
    """Send one mail with the page's values to ``recipient``. ValueError says what is wrong in the values."""
    now = current()
    changed = clean(sent, now)
    password = password_for(sent, now, changed)
    smtp = {**now["smtp"], **changed.get("smtp", {})}
    sender = changed.get("sender", now["sender"])
    if not smtp["server"]:
        raise ValueError("Enter the mail server.")
    _need_sender(changed, now)
    service = SendMailService(smtp["server"], smtp["port"], smtp["username"], password)
    step = "connect"
    try:
        service.connect()
        if smtp["tls"]:
            step = "encryption"
            service.start_tls()
        step = "login"
        service.login()
        step = "send"
        service.publish_email(subject="Suspicious test mail", sender=sender, recipient=recipient,
                              html="<p>Outgoing mail works.</p>")
    except Exception:  # noqa: BLE001  # the server's words are not passed on
        return {"ok": False, "step": step, "error": _SAID[step], "recipient": recipient}
    try:
        service.close()
    except Exception:  # noqa: BLE001  # already sent
        pass
    return {"ok": True, "step": "", "error": "", "recipient": recipient}
