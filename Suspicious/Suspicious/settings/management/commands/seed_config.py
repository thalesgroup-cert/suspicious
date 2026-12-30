"""Seed the runtime config tier into RuntimeConfig from settings.json.

Fields changed on the connector page are kept (``settings.page_values``).
Idempotent (update_or_create per section). Secret leaf fields are stripped
before seeding: they live in Vault, provisioned separately. Wired into
`make deploy` after migrate.
"""
from __future__ import annotations

import copy

from django.core.management.base import BaseCommand

from suspicious._config_common import dotted_get, load_file, load_settings, load_shipped_defaults, settings_get
from settings import page_values
from settings.config import SECRET_FIELDS
from settings.models import RuntimeConfig

def _strip_secrets(section: str, value: dict) -> dict:
    secrets = set(SECRET_FIELDS.get(section, ()))
    cleaned = {k: v for k, v in value.items() if k not in secrets}
    if section == "integrations.misp":
        inst = cleaned.get("instances")
        if isinstance(inst, dict):
            cleaned["instances"] = {
                # None stays: it says the instance was removed, and must not fall back to the seeded one.
                name: {k: v for k, v in conf.items() if k != "api_key"} if isinstance(conf, dict) else None
                for name, conf in inst.items() if conf is None or isinstance(conf, dict)
            }
    return cleaned


class Command(BaseCommand):
    help = "Seed runtime config (non-secret) from settings.json into the DB."

    def add_arguments(self, parser):
        parser.add_argument("--missing", action="store_true",
                            help="Only add the sections the database does not have yet; change nothing saved.")

    def handle(self, *args, **options):
        from settings.config import SCOPE_SECTIONS, _scope_for_section
        load_settings.cache_clear()
        given, shipped = load_file(), load_shipped_defaults()
        sections = [s for group in SCOPE_SECTIONS.values() for s in group]
        seeded = 0
        for section in sections:
            raw = settings_get(section, None)
            # A default is never stored: it is read as it is, so it follows .env and later releases.
            default_only = dotted_get(given, section) is None and dotted_get(shipped, section) is not None
            if not isinstance(raw, dict) or default_only:
                continue
            value = _strip_secrets(section, raw)
            scope = _scope_for_section(section)
            row = RuntimeConfig.objects.filter(scope=scope, key=section).first()
            if row and options["missing"]:
                continue
            value = copy.deepcopy(value)  # not the process-wide loaded settings
            kept = page_values.apply(value, row.page_values if row else {})
            RuntimeConfig.objects.update_or_create(
                scope=scope,
                key=section,
                defaults={"value": value, "page_values": kept},
            )
            if kept:  # names only: a value may be an internal address
                self.stdout.write(f"Kept what was saved on the connector page over settings.json, "
                                  f"{section}: {', '.join(sorted(kept))}")
            RuntimeConfig.objects.filter(key=section).exclude(scope=scope).delete()
            seeded += 1
        self.stdout.write(self.style.SUCCESS(f"Seeded {seeded} runtime config sections."))
