"""
Lazy MISP settings loader — raises at call time, not at import time.
"""
from __future__ import annotations
import logging
from .models import MISPConfig, MISPSettings

logger = logging.getLogger(__name__)


def instance_section(name: str) -> dict:
    """One MISP instance. The connector page saves into ``integrations.misp``, so that wins over the
    instance's own seeded section, which still supplies the Vault key."""
    from settings.config import get_section

    saved = (get_section("integrations.misp").get("instances") or {}).get(name, {})
    if saved is None:  # removed through the API: do not fall back to the seeded section
        return {}
    return {**get_section(f"integrations.misp.instances.{name}"),
            **{k: v for k, v in saved.items() if k != "api_key"}}


def load_misp_settings() -> MISPSettings:
    from settings.config import get_section

    primary   = instance_section("primary")
    secondary = instance_section("secondary")
    misp_cfg  = get_section("integrations.misp")

    return MISPSettings(
        suspicious=MISPConfig(
            url=primary.get("url", "http://localhost:8880"),
            key=primary.get("api_key", ""),
            ssl_verify=bool(primary.get("ssl_verify", False)),
        ),
        security=MISPConfig(
            url=secondary["url"],
            key=secondary.get("api_key", ""),
            ssl_verify=bool(secondary.get("ssl_verify", False)),
        ) if secondary.get("url") else None,
        tags=misp_cfg.get("default_tags", {}),
    )
