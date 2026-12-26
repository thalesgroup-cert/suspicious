"""Take over an existing feeder config.json, read on stdin, once. Run at every `make up` and deploy.

What the backend already holds is kept. The certificate files are read beforehand, in the feeder's container
(``inline_certificates.py``); a mailbox whose file could not be read is named. Names are printed, never a value.
"""
from __future__ import annotations

import json
import os
import sys

from django.core.management.base import BaseCommand
from django.db import transaction

from api.views.mailboxes import MailboxSerializer
from settings import page_values
from settings.config import get_section, invalidate_cache
from settings.feeder import FEEDER_OPTIONS, IMPORT_MARKER, secret_name
from settings.models import Mailbox, RuntimeConfig, SettingChange
from suspicious._config_common import dotted_get, load_shipped_defaults
from suspicious.secrets import set_secret

MIB = 1024 * 1024

# config.json "mail" field -> the backend section and field (the inverse of the feeder's _api_to_feeder_json)
MAIL = {
    "server": ("email.smtp", "server"), "port": ("email.smtp", "port"), "username": ("email.smtp", "username"),
    "tls": ("email.smtp", "tls"), "footer": ("email.content", "footer"), "group": ("email.content", "team_name"),
    "company_name": ("email.content", "global_domain"), "company_url": ("email.content", "website"),
    "suspicious_web": ("email.links", "submissions"), "glossary": ("email.links", "glossary"),
    "inquiry": ("email.links", "inquiry"), "inquiry_text": ("email.links", "inquiry_text"),
    "security": ("email.links", "security_contact"), "security_msg": ("email.links", "security_text"),
}


class Command(BaseCommand):
    help = "Import mailboxes, options and mail settings from a feeder config.json given on stdin (once)."

    def handle(self, *args, **options):
        text = sys.stdin.read().strip()
        if not text or SettingChange.objects.filter(key=IMPORT_MARKER).exists():
            return
        try:
            config = json.loads(text)
            connectors = config.get("mail-connectors") or {}
            boxes = [(name, conf, encryption) for group, encryption in (("imaps", "tls"), ("imap", "none"))
                     for name, conf in (connectors.get(group) or {}).items()]
        except (ValueError, AttributeError):
            self.stderr.write("The feeder's config.json is not valid JSON of the expected shape: nothing imported.")
            return
        if not (os.environ.get("SECRETS_MASTER_KEY") or os.environ.get("VAULT_ADDR")):
            self.stderr.write("No secret store (SECRETS_MASTER_KEY or VAULT_ADDR): the feeder's config.json "
                              "was not imported.")
            return
        with transaction.atomic():
            for name, conf, encryption in boxes:
                self._mailbox(name, conf, encryption)
            self._options(config)
            self._mail(config.get("mail") or {})
            SettingChange.objects.create(key=IMPORT_MARKER)

    def _mailbox(self, name, conf, encryption):
        if not isinstance(conf, dict) or (conf.get("host"), conf.get("password")) == ("localhost", "imap_password"):
            return  # a sample entry, never a real mailbox
        if Mailbox.objects.filter(name=name).exists():
            return
        fields = {
            "name": name, "enabled": bool(conf.get("enable")), "host": conf.get("host"), "port": conf.get("port"),
            "encryption": encryption, "login": conf.get("login"), "password": conf.get("password"),
            "folder": conf.get("mailbox_to_monitor") or "INBOX"}
        certificates = {field: conf[source] for field, source in (
            ("ca_cert", "rootca_pem"), ("client_cert", "client_cert_pem"), ("client_key", "client_key_pem"),
        ) if encryption == "tls" and conf.get(source)}
        serializer = MailboxSerializer(data={**fields, **certificates})
        refused = not serializer.is_valid() and any(f in serializer.errors for f in certificates)
        if refused:  # the mailbox is taken without them, and named below
            certificates = {}
            serializer = MailboxSerializer(data=fields)
        if not serializer.is_valid():
            self.stderr.write(f"Mailbox '{name}' was not imported: check {', '.join(sorted(serializer.errors))}.")
            return
        data = dict(serializer.validated_data)
        secrets = {f: data.pop(f) for f in ("password", "client_key") if data.get(f)}
        box = Mailbox.objects.create(**data)
        for field, value in secrets.items():
            set_secret(secret_name(box.pk, field), value)
        self.stdout.write(f"Mailbox '{name}' was imported.")
        unread = [source for source, found in (("rootcafile", "ca_cert"), ("certfile", "client_cert"),
                                               ("keyfile", "client_key")) if conf.get(source) and found not in certificates]
        if encryption == "tls" and unread:
            self.stdout.write(f"Mailbox '{name}': {', '.join(unread)} not read, upload on the Settings page.")

    def _options(self, config):
        caps = config.get("caps") if isinstance(config.get("caps"), dict) else {}
        found = {
            "feeder.check_interval_seconds": config.get("timer-inbox-emails"),
            "feeder.imap_idle": config.get("imap-idle"),
            "feeder.max_attachment_mb": caps.get("max_attachment_bytes"),
            "feeder.max_attachments": caps.get("max_attachments"),
            "feeder.max_total_mb": caps.get("max_total_bytes"),
        }
        for key, value in found.items():
            option = FEEDER_OPTIONS[key]
            if option.kind == "bool":
                if not isinstance(value, bool):
                    continue
            else:
                if not isinstance(value, (int, float)) or isinstance(value, bool):
                    continue
                if key.endswith("_mb"):
                    value = value // MIB
                value = min(max(int(value), option.minimum), option.maximum)
            if value != option.default and not RuntimeConfig.objects.filter(key=key).exists():
                RuntimeConfig.objects.create(scope="feeder", key=key, value=value)
                transaction.on_commit(lambda key=key: invalidate_cache(key))

    def _mail(self, mail):
        shipped = load_shipped_defaults()
        sections: dict[str, dict] = {}
        for old, (section, field) in MAIL.items():
            sections.setdefault(section, {})[field] = mail.get(old)
        # An SMTP account belongs to one server: none of it is taken while the backend already names a server.
        smtp_in_use = bool(get_section("email.smtp").get("server"))
        if smtp_in_use:
            sections.pop("email.smtp", None)
        sections["email.socials"] = mail.get("socials") if isinstance(mail.get("socials"), dict) else {}
        for section, sent in sections.items():
            held = get_section(section)
            new = {field: value for field, value in sent.items()
                   if value not in (None, "")
                   and held.get(field) in (None, "", dotted_get(shipped, f"{section}.{field}"))}
            if not new:
                continue
            before = {k: v for k, v in held.items() if k != "password"}
            row = RuntimeConfig.objects.filter(scope="shared", key=section).first()
            RuntimeConfig.objects.update_or_create(scope="shared", key=section, defaults={
                "value": {**before, **new},
                "page_values": page_values.record(row.page_values if row else {}, before, {**before, **new})})
            transaction.on_commit(lambda section=section: invalidate_cache(section))
        if mail.get("password") and not smtp_in_use and not get_section("email.smtp").get("password"):
            try:
                set_secret("email.smtp.password", mail["password"])
            except Exception:  # noqa: BLE001  # the shipped Vault policy refuses this path
                self.stderr.write("The SMTP password was not saved: put it in the secret store yourself.")
