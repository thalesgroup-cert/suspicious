"""Names of the buckets that were fixed in code. Each resolves, first match wins, from an environment
variable, a Django setting of the same name, the ``storage.s3`` key, else the old default, so a
deployment where bucket names are global (GCS, S3NS) can give each purpose its own."""
from __future__ import annotations

import os

from django.conf import settings

from suspicious._config_common import settings_get

# kind: (environment variable and Django setting, storage.s3 key, default)
DEFAULTS = {
    "previews": ("MAIL_PREVIEW_BUCKET", "previews_bucket", "mail-previews"),
    "screenshots": ("SCREENSHOT_BUCKET", "screenshots_bucket", "analyzer-screenshots"),
    "ai_models": ("AI_MODELS_BUCKET", "ai_models_bucket", "ai-models"),
    "ai_datasets": ("AI_DATASETS_BUCKET", "ai_datasets_bucket", "ai-datasets"),
}


def get_section(name: str) -> dict:
    from settings.config import get_section as _get

    return _get(name)


def feeder_bucket() -> str:
    """The one shared bucket of the feeder's submissions."""
    # no secret is read and no error swallowed: a store that is down must not move the submissions elsewhere
    from settings.config import plain_section

    return str(plain_section("storage.s3").get("feeder_bucket") or "suspicious-feeder")


def bucket_name(kind: str, *, runtime: bool = True) -> str:
    """The bucket for ``kind``. ``runtime=False`` reads settings.json only (system checks run without
    a database); the default also sees the runtime config, like the avatars bucket."""
    var, key, default = DEFAULTS[kind]
    name = os.environ.get(var) or getattr(settings, var, None)
    if name:
        return str(name)
    if runtime:
        try:
            name = (get_section("storage.s3") or {}).get(key)
        except Exception:  # noqa: BLE001 -- a bucket name must not need a working config store
            name = None
    else:
        name = settings_get(f"storage.s3.{key}", None)
    return str(name) if name else default
