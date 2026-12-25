"""Move the mail logos kept as base64 in the settings into the object store. Run at every deploy.

Only the logos a mail shows are moved, and an image already in the store is never replaced.
Names and reasons are printed, never a value: a logo may be an internal address.
"""
from __future__ import annotations

import base64
import binascii

from django.core.management.base import BaseCommand

from common import branding
from settings.models import RuntimeConfig, SettingChange
from suspicious._config_common import settings_get

# slot -> the names it was known under, the first one set wins (the backend's, then the sample file's)
NAMES = {"company": ("company-png", "company-svg", "company"), "suspicious": ("acknowledge-badmail",)}


def _old_logos() -> dict:
    logos = settings_get("email.logos", None)
    logos = dict(logos) if isinstance(logos, dict) else {}
    for key, pick in (("email", lambda v: v.get("logos")), ("email.logos", lambda v: v)):  # the database wins
        for row in RuntimeConfig.objects.filter(key=key).order_by("id"):
            value = pick(row.value) if isinstance(row.value, dict) else None
            if isinstance(value, dict):
                logos.update({name: v for name, v in value.items() if v})
    return logos


def _image_bytes(value: str) -> bytes:
    """The bytes of a data URI or of bare base64, an SVG drawn as PNG. ValueError says why not."""
    if value.startswith(("http://", "https://", "/")) and not value.startswith("/9j/"):  # /9j/: a bare JPEG
        raise ValueError("it is an address, not an image: upload the file on the Settings page")
    payload = value.split(",", 1)[1] if value.startswith("data:") and "," in value else value
    try:
        data = base64.b64decode("".join(payload.split()), validate=True)
    except binascii.Error:
        raise ValueError("it is not base64") from None
    if data.lstrip()[:5] in (b"<?xml", b"<svg "):
        import cairosvg

        try:
            data = cairosvg.svg2png(bytestring=data, output_width=branding.MAX_SIZE[0], unsafe=False) \
                if len(data) <= branding.MAX_UPLOAD_BYTES else data
        except Exception:  # noqa: BLE001
            raise ValueError("the SVG cannot be drawn") from None
    return data


class Command(BaseCommand):
    help = "Move base64 mail logos from the settings to the object store (never overwrites)."

    def handle(self, *args, **options):
        logos = _old_logos()
        for slot, names in NAMES.items():
            name = next((n for n in names if isinstance(logos.get(n), str) and logos[n].strip()), None)
            # A save or reset on the page, or an earlier move: the old value is never used again.
            moved = f"branding-import.{slot}"
            if name is None or SettingChange.objects.filter(key__in=(f"branding.{slot}", moved)).exists():
                continue
            try:
                if branding.read_image(slot) is not None:
                    continue
                branding.save_image(slot, _image_bytes(logos[name].strip()))
            except ValueError as exc:
                self.stderr.write(f"Logo '{name}' was not moved: {exc}.")
            except branding.StoreUnavailable:
                self.stderr.write(f"Logo '{name}' was not moved: the image storage cannot be reached.")
            else:
                SettingChange.objects.create(key=moved)  # not the page's key: it shows no "changed by"
                self.stdout.write(f"Logo '{name}' is now the {slot} image in the object store.")
