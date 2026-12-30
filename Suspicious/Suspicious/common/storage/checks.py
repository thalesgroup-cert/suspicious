import os

from django.conf import settings as django_settings
from django.core.checks import Error, Warning, register

from suspicious._config_common import settings_get

from .registry import known_providers


def unknown_provider_candidates():
    """(source, name) for every configured provider name that is not registered.
    Reads env and settings.json only, so it is safe before the DB is up."""
    candidates = {
        "env STORAGE_PROVIDER": os.environ.get("STORAGE_PROVIDER"),
        "settings.json storage.provider": settings_get("storage.provider", None),
    }
    names = {source: str(raw or "").strip().lower() for source, raw in candidates.items()}
    return [(source, name) for source, name in names.items() if name and name not in known_providers()]


@register()
def check_storage_provider(app_configs, **kwargs):
    return [
        Error(
            f"Unknown storage provider {name!r} (from {source}).",
            hint=f"Registered providers: {', '.join(known_providers())}.",
            id="storage.E001",
        )
        for source, name in unknown_provider_candidates()
    ]


_DEFAULT_BUCKETS = {
    "media_bucket": "suspicious-media",
    "avatars_bucket": "suspicious-avatars",
}
# Django setting or environment variable: (storage.s3 key, default)
_SETTING_DEFAULT_BUCKETS = {
    "MAIL_PREVIEW_BUCKET": ("previews_bucket", "mail-previews"),
    "SCREENSHOT_BUCKET": ("screenshots_bucket", "analyzer-screenshots"),
    "AI_MODELS_BUCKET": ("ai_models_bucket", "ai-models"),
    "AI_DATASETS_BUCKET": ("ai_datasets_bucket", "ai-datasets"),
}


@register()
def check_gcs_default_buckets(app_configs, **kwargs):
    provider = str(os.environ.get("STORAGE_PROVIDER") or settings_get("storage.provider", None) or "").strip().lower()
    platform = str(settings_get("storage.s3.credentials", "") or "").strip().lower() == "platform"
    if provider != "gcs" and not platform:
        return []
    used = [name for key, name in _DEFAULT_BUCKETS.items()
            if (settings_get(f"storage.s3.{key}", None) or name) == name]
    used += [default for key, (s3_key, default) in _SETTING_DEFAULT_BUCKETS.items()
             if (os.environ.get(key) or getattr(django_settings, key, None)
                 or settings_get(f"storage.s3.{s3_key}", None) or default) == default]
    if not used:
        return []
    return [Warning(
        f"Cloud storage with default bucket names still in use: {', '.join(used)}.",
        hint="AWS and GCS bucket names are global and can be claimed by anyone; set explicit, unique names.",
        id="storage.W001",
    )]
