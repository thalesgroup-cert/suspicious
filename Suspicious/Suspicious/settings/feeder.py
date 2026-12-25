"""The email feeder's configuration as the Settings page keeps it: options here, mailboxes in ``Mailbox``."""
from __future__ import annotations

from typing import Any

from settings.config import get_config
from settings.options import Option, default_of

FEEDER = "Feeder"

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
