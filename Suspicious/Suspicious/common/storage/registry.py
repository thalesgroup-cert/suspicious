import logging
import os
import threading
from typing import Callable

from .base import ObjectStore, StoreError
from .s3 import S3Store

DEFAULT_PROVIDER = "s3"
logger = logging.getLogger(__name__)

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


def _stored_stamp():
    """The stamp as the database has it now, past every cache; raises when the database cannot be asked."""
    from settings.models import RuntimeConfig

    return RuntimeConfig.objects.filter(key="storage.saved").values_list("value", flat=True).first()


def _get(presign: bool) -> ObjectStore:
    """The cached client, rebuilt after a save on the Settings page. A database or cache that is down
    never moves storage: without a fresh answer the old client stays, and a process that has none but
    knows of a save fails rather than build from settings.json."""
    global _built_with, _stores
    from settings.config import get_config, invalidate_cache

    try:
        stamp = get_config("storage.saved", None)
    except Exception:  # noqa: BLE001  # no stamp to read: nothing changes
        stamp = None
    store = _stores.get(presign)
    if store is not None and (not stamp or stamp == _built_with):
        return store
    with _lock:
        if stamp and stamp != _built_with:
            try:
                fresh = _stored_stamp()
                for key in ("storage.provider", "storage.s3", "storage.gcs"):
                    invalidate_cache(key)  # a slower process may have just cached the old section again
                built = _build(presign)
            except Exception as exc:  # noqa: BLE001
                if presign in _stores:
                    logger.warning("storage: saved settings could not be applied (%s); the old client stays",
                                   type(exc).__name__)
                    return _stores[presign]
                if isinstance(exc, (StorageConfigError, StoreError)):
                    raise
                raise StoreError("unavailable", "the saved storage settings cannot be read") from None
            _stores, _built_with = {presign: built}, fresh
        elif presign not in _stores:
            _stores[presign] = _build(presign)
        return _stores[presign]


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
