import os
import threading
from typing import Callable

from .base import ObjectStore
from .s3 import S3Store

DEFAULT_PROVIDER = "s3"

Factory = Callable[[dict, bool], ObjectStore]


class StorageConfigError(Exception):
    pass


_providers: dict[str, Factory] = {}
_stores: dict[bool, ObjectStore] = {}
_lock = threading.Lock()
_built_with = None  # the ``storage.saved`` stamp the cached stores were built with


def register_provider(name: str, factory: Factory) -> None:
    _providers[name] = factory


def known_providers() -> list[str]:
    return sorted(_providers)


def check_provider_name(name: str) -> None:
    if name not in _providers:
        raise StorageConfigError(
            f"Unknown storage provider {name!r}; registered providers: {', '.join(known_providers())}"
        )


def configured_provider_name() -> str:
    from settings.config import get_config

    try:
        name = get_config("storage.provider", None)
    except Exception:
        name = None
    return str(name or os.environ.get("STORAGE_PROVIDER") or DEFAULT_PROVIDER).strip().lower()


def build(name: str, cfg: dict, presign: bool) -> ObjectStore:
    """A store of these values, cached nowhere: the Settings page tries them before they are saved."""
    check_provider_name(name)
    try:
        return _providers[name](cfg, presign)
    except KeyError as exc:
        raise StorageConfigError(f"storage.{name}.{exc.args[0]} is not set") from exc


def _build(presign: bool) -> ObjectStore:
    from settings.config import get_section

    name = configured_provider_name()
    check_provider_name(name)
    return build(name, get_section(f"storage.{name}"), presign)


def _rebuild_if_saved() -> None:
    """A save on the Settings page writes a new stamp. None, or a stamp that cannot be read, changes nothing:
    a database or cache that is down must not move storage."""
    global _built_with
    from settings.config import get_config

    try:
        stamp = get_config("storage.saved", None)
    except Exception:  # noqa: BLE001
        return
    if stamp and stamp != _built_with:
        with _lock:
            _stores.clear()
            _built_with = stamp


def _get(presign: bool) -> ObjectStore:
    _rebuild_if_saved()
    store = _stores.get(presign)
    if store is None:
        with _lock:
            store = _stores.get(presign)
            if store is None:
                store = _stores[presign] = _build(presign)
    return store


def get_store() -> ObjectStore:
    return _get(False)


def get_presign_store() -> ObjectStore:
    return _get(True)


def reset_store_cache() -> None:
    global _built_with
    with _lock:
        _stores.clear()
        _built_with = None


register_provider("s3", lambda cfg, presign: S3Store.from_config(cfg, presign=presign))


def _gcs(cfg: dict, presign: bool) -> ObjectStore:
    from .gcs import GcsStore

    return GcsStore.from_config(cfg, presign=presign)


register_provider("gcs", _gcs)
