"""The email feeder's configuration as the Settings page keeps it: options here, mailboxes in ``Mailbox``."""
from __future__ import annotations

from typing import Any

from settings.config import get_config
from settings.models import Mailbox, SettingChange
from settings.options import Option, default_of
from suspicious.secrets import get_secret

FEEDER = "Feeder"
IMPORT_MARKER = "feeder-import"  # the SettingChange an import of a config.json leaves

FEEDER_OPTIONS: dict[str, Option] = {o.key: o for o in (
    Option("feeder.check_interval_seconds", FEEDER, "Check interval (seconds)",
           "How often the mailboxes are read. With IMAP IDLE and a single mailbox, new mail is read at once.",
           "int", 10, minimum=5, maximum=3600),
    Option("feeder.imap_idle", FEEDER, "IMAP IDLE",
           "Let the mail server announce new mail. Used only with one mailbox that supports it.", "bool", True),
    Option("feeder.max_attachment_mb", FEEDER, "Largest attachment (MiB)",
           "A larger attachment is not taken in.", "int", 25, minimum=1, maximum=100),
    Option("feeder.max_attachments", FEEDER, "Attachments per mail",
           "Attachments past this number are not taken in.", "int", 50, minimum=1, maximum=500),
    Option("feeder.max_total_mb", FEEDER, "Largest total per mail (MiB)",
           "All attachments of one mail together.", "int", 50, minimum=1, maximum=500),
)}


def feeder_option(key: str) -> Any:
    default = default_of(FEEDER_OPTIONS[key])
    value = get_config(key, default)
    return default if value is None else value


def secret_name(mailbox_id: int, field: str) -> str:
    """Under ``integrations.``, the prefix the shipped Vault policy lets the backend write."""
    return f"integrations.mailbox.{mailbox_id}.{field}"


def _connector(box: Mailbox) -> dict:
    """One mailbox in the feeder's ``mail-connectors`` shape. A secret store error is raised, never read as empty."""
    # fresh: a password cached before the server was changed must never go to the new server
    def secret(field: str) -> str | None:
        return get_secret(secret_name(box.pk, field), fresh=True)

    return {
        "enable": box.enabled, "host": box.host, "port": box.port, "login": box.login,
        "password": secret("password") or "", "mailbox_to_monitor": box.folder,
        "rootca_pem": box.ca_cert or None, "client_cert_pem": box.client_cert or None,
        "client_key_pem": (secret("client_key") or None) if box.client_cert else None,
    }


def _configured_here() -> bool:
    """Whether mailboxes were ever set up in the backend. Until then a feeder keeps those of its own config.json."""
    return (Mailbox.objects.exists() or SettingChange.objects.filter(key=IMPORT_MARKER).exists()
            or SettingChange.objects.filter(key__startswith="mailbox.").exists())


def feeder_payload() -> dict:
    """What GET /api/config/feeder/ adds for the feeder itself."""
    if not _configured_here():
        return {}
    connectors: dict = {"imap": {}, "imaps": {}}
    for box in Mailbox.objects.order_by("name"):
        connectors["imaps" if box.encryption == "tls" else "imap"][box.name] = _connector(box)
    mib = 1024 * 1024
    return {
        "mail-connectors": connectors,
        "timer-inbox-emails": feeder_option("feeder.check_interval_seconds"),
        "imap-idle": feeder_option("feeder.imap_idle"),
        "caps": {"max_attachment_bytes": feeder_option("feeder.max_attachment_mb") * mib,
                 "max_attachments": feeder_option("feeder.max_attachments"),
                 "max_total_bytes": feeder_option("feeder.max_total_mb") * mib},
    }
