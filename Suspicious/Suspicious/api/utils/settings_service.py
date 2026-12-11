from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Any, Callable, Type

from django.contrib.auth import get_user_model
from django.db import transaction
from django.db.models import Model, QuerySet
from rest_framework.exceptions import NotFound, ValidationError

from domain_process.models import Domain
from hash_process.models import Hash
from ip_process.models import IP
from profiles.models import CISOProfile
from settings.models import (
    AllowListDomain,
    AllowListFile,
    AllowListFiletype,
    AllowListIp,
    CampaignDomainAllowList,
    DenyListDomain,
    WatcherLegitDomain,
    WatcherMonitoredDomain,
    ListChangeLog,
)

User = get_user_model()

# Return type for all bulk create handlers

CreateResult = dict[str, list[str]]

_EMPTY_RESULT: CreateResult = {
    "created": [],
    "duplicates": [],
    "watcher_conflicts": [],
}


def _make_result(
    *,
    created: list[str],
    duplicates: list[str],
    watcher_conflicts: list[str],
) -> CreateResult:
    return {
        "created": created,
        "duplicates": duplicates,
        "watcher_conflicts": watcher_conflicts,
    }


# Config dataclass

@dataclass(frozen=True)
class ListSectionConfig:
    section: str
    model: Type[Model]
    value_getter: Callable[[Model], str]
    created_at_attr: str = "creation_date"
    queryset_factory: Callable[[], QuerySet] | None = None
    bulk_create_handler: Callable[[list[str], User], CreateResult] | None = None
    allow_delete: bool = True
    # Extra per-row fields (e.g. the allow-list's include_subdomains) and the ones a PATCH may change.
    extra_getter: Callable[[Model], dict[str, Any]] | None = None
    patchable: tuple[str, ...] = ()

    def get_queryset(self) -> QuerySet:
        if self.queryset_factory is not None:
            return self.queryset_factory()
        return self.model.objects.all()


# Queryset factories (unchanged)

def _domain_list_queryset(model: Type[Model]) -> QuerySet:
    return model.objects.select_related("domain", "user").order_by("-creation_date")


def _hash_list_queryset() -> QuerySet:
    return AllowListFile.objects.select_related("linked_file_hash", "user").order_by("-creation_date")


def _ip_list_queryset() -> QuerySet:
    return AllowListIp.objects.select_related("ip", "user").order_by("-creation_date")


def _filetype_queryset() -> QuerySet:
    return AllowListFiletype.objects.select_related("user").order_by("-creation_date")


def _ciso_queryset() -> QuerySet:
    return CISOProfile.objects.select_related("user").order_by("user__username")


def _watcher_legit_queryset() -> QuerySet:
    return WatcherLegitDomain.objects.select_related("domain").order_by("-last_update", "-creation_date")


def _watcher_monitored_queryset() -> QuerySet:
    return WatcherMonitoredDomain.objects.select_related("domain").order_by("-last_update", "-creation_date")


# Bulk create handlers: all return CreateResult

def _bulk_create_domain_links(
    *,
    values: list[str],
    user: User,
    through_model: Type[Model],
) -> CreateResult:
    """
    Create domain allowlist/denylist entries with full conflict reporting.

    Buckets:
      watcher_conflicts: value is in WatcherLegitDomain OR WatcherMonitoredDomain
                          (managed by Watcher; user does not need to add manually)
      duplicates       : value already in this editable list for this user
      created          : genuinely new entries
    """
    # ── Pre-fetch sets for O(1) lookups ──────────────────────────────────
    watcher_legit_set = set(
        WatcherLegitDomain.objects.filter(domain__value__in=values)
        .values_list("domain__value", flat=True)
    )
    watcher_monitored_set = set(
        WatcherMonitoredDomain.objects.filter(domain__value__in=values)
        .values_list("domain__value", flat=True)
    )
    watcher_set = watcher_legit_set | watcher_monitored_set

    existing_links = set(
        through_model.objects.filter(domain__value__in=values)
        .values_list("domain__value", flat=True)
    )

    # ── Classify each incoming value ─────────────────────────────────────
    watcher_conflicts: list[str] = []
    duplicates: list[str] = []
    to_create_values: list[str] = []

    for value in values:
        if value in watcher_set:
            watcher_conflicts.append(value)
        elif value in existing_links:
            duplicates.append(value)
        else:
            to_create_values.append(value)

    if not to_create_values:
        return _make_result(
            created=[],
            duplicates=duplicates,
            watcher_conflicts=watcher_conflicts,
        )

    # ── Get-or-create Domain objects for the new values ──────────────────
    domain_map = {
        d.value: d
        for d in Domain.objects.filter(value__in=to_create_values)
    }
    missing = [v for v in to_create_values if v not in domain_map]
    if missing:
        Domain.objects.bulk_create([Domain(value=v) for v in missing])
        domain_map.update(
            {d.value: d for d in Domain.objects.filter(value__in=missing)}
        )

    # ── Bulk create the through-model entries ─────────────────────────────
    new_entries = [
        through_model(domain=domain_map[v], user=user)
        for v in to_create_values
    ]
    through_model.objects.bulk_create(new_entries, ignore_conflicts=True)

    created_ids = list(
        through_model.objects.filter(domain__value__in=to_create_values)
        .values_list("id", flat=True)
    )

    return _make_result(
        created=[str(pk) for pk in created_ids],
        duplicates=duplicates,
        watcher_conflicts=watcher_conflicts,
    )


def _bulk_create_hash_links(values: list[str], user: User) -> CreateResult:
    """
    Create file hash allowlist entries with duplicate reporting.

    No watcher equivalent for hashes: watcher_conflicts is always empty.
    """
    existing_links = set(
        AllowListFile.objects.filter(linked_file_hash__value__in=values)
        .values_list("linked_file_hash__value", flat=True)
    )

    duplicates: list[str] = []
    to_create_values: list[str] = []

    for value in values:
        if value in existing_links:
            duplicates.append(value)
        else:
            to_create_values.append(value)

    if not to_create_values:
        return _make_result(created=[], duplicates=duplicates, watcher_conflicts=[])

    hash_map = {h.value: h for h in Hash.objects.filter(value__in=to_create_values)}
    missing = [v for v in to_create_values if v not in hash_map]
    if missing:
        Hash.objects.bulk_create([Hash(value=v) for v in missing])
        hash_map.update({h.value: h for h in Hash.objects.filter(value__in=missing)})

    new_entries = [
        AllowListFile(linked_file_hash=hash_map[v], user=user)
        for v in to_create_values
    ]
    AllowListFile.objects.bulk_create(new_entries, ignore_conflicts=True)

    created_ids = list(
        AllowListFile.objects.filter(linked_file_hash__value__in=to_create_values)
        .values_list("id", flat=True)
    )

    return _make_result(
        created=[str(pk) for pk in created_ids],
        duplicates=duplicates,
        watcher_conflicts=[],
    )


def _bulk_create_ip_links(values: list[str], user: User) -> CreateResult:
    """
    Create IP allowlist entries with duplicate reporting.

    No watcher equivalent for IPs: watcher_conflicts is always empty.
    """
    normalised: list[str] = []
    invalid: list[str] = []
    for value in values:
        try:
            normalised.append(ipaddress.ip_address(value).compressed)
        except ValueError:
            invalid.append(value)
    if invalid:
        raise ValidationError(
            {"values": [f"Not a valid IP address: {v}" for v in invalid]}
        )
    values = normalised

    existing_links = set(
        AllowListIp.objects.filter(ip__address__in=values)
        .values_list("ip__address", flat=True)
    )

    duplicates: list[str] = []
    to_create_values: list[str] = []

    for value in values:
        if value in existing_links:
            duplicates.append(value)
        else:
            to_create_values.append(value)

    if not to_create_values:
        return _make_result(created=[], duplicates=duplicates, watcher_conflicts=[])

    ip_map = {i.address: i for i in IP.objects.filter(address__in=to_create_values)}
    missing = [v for v in to_create_values if v not in ip_map]
    if missing:
        IP.objects.bulk_create([IP(address=v) for v in missing])
        ip_map.update({i.address: i for i in IP.objects.filter(address__in=missing)})

    new_entries = [
        AllowListIp(ip=ip_map[v], user=user)
        for v in to_create_values
    ]
    AllowListIp.objects.bulk_create(new_entries, ignore_conflicts=True)

    created_ids = list(
        AllowListIp.objects.filter(ip__address__in=to_create_values)
        .values_list("id", flat=True)
    )

    return _make_result(
        created=[str(pk) for pk in created_ids],
        duplicates=duplicates,
        watcher_conflicts=[],
    )


def _bulk_create_filetypes(values: list[str], user: User) -> CreateResult:
    """
    Create filetype allowlist entries with duplicate reporting.
    """
    existing_values = set(
        AllowListFiletype.objects.filter(filetype__in=values)
        .values_list("filetype", flat=True)
    )

    duplicates: list[str] = []
    to_create_values: list[str] = []

    for value in values:
        if value in existing_values:
            duplicates.append(value)
        else:
            to_create_values.append(value)

    if not to_create_values:
        return _make_result(created=[], duplicates=duplicates, watcher_conflicts=[])

    new_entries = [AllowListFiletype(filetype=v, user=user) for v in to_create_values]
    AllowListFiletype.objects.bulk_create(new_entries, ignore_conflicts=True)

    created_ids = list(
        AllowListFiletype.objects.filter(filetype__in=to_create_values)
        .values_list("id", flat=True)
    )

    return _make_result(
        created=[str(pk) for pk in created_ids],
        duplicates=duplicates,
        watcher_conflicts=[],
    )


# Section registry

SETTINGS_LIST_SECTIONS: dict[str, ListSectionConfig] = {
    "domains_allow": ListSectionConfig(
        section="domains_allow",
        model=AllowListDomain,
        queryset_factory=lambda: _domain_list_queryset(AllowListDomain),
        value_getter=lambda obj: obj.domain.value if obj.domain else "",
        bulk_create_handler=lambda values, user: _bulk_create_domain_links(
            values=values,
            user=user,
            through_model=AllowListDomain,
        ),
        extra_getter=lambda obj: {"include_subdomains": obj.include_subdomains},
        patchable=("include_subdomains",),
    ),
    "domains_deny": ListSectionConfig(
        section="domains_deny",
        model=DenyListDomain,
        queryset_factory=lambda: _domain_list_queryset(DenyListDomain),
        value_getter=lambda obj: obj.domain.value if obj.domain else "",
        bulk_create_handler=lambda values, user: _bulk_create_domain_links(
            values=values,
            user=user,
            through_model=DenyListDomain,
        ),
    ),
    "campaign_domains_allow": ListSectionConfig(
        section="campaign_domains_allow",
        model=CampaignDomainAllowList,
        queryset_factory=lambda: _domain_list_queryset(CampaignDomainAllowList),
        value_getter=lambda obj: obj.domain.value if obj.domain else "",
        bulk_create_handler=lambda values, user: _bulk_create_domain_links(
            values=values,
            user=user,
            through_model=CampaignDomainAllowList,
        ),
    ),
    "emails_files_allow": ListSectionConfig(
        section="emails_files_allow",
        model=AllowListFile,
        queryset_factory=_hash_list_queryset,
        value_getter=lambda obj: obj.linked_file_hash.value if obj.linked_file_hash else "",
        bulk_create_handler=_bulk_create_hash_links,
    ),
    "ips_allow": ListSectionConfig(
        section="ips_allow",
        model=AllowListIp,
        queryset_factory=_ip_list_queryset,
        value_getter=lambda obj: obj.ip.address if obj.ip else "",
        bulk_create_handler=_bulk_create_ip_links,
    ),
    "filetypes_allow": ListSectionConfig(
        section="filetypes_allow",
        model=AllowListFiletype,
        queryset_factory=_filetype_queryset,
        value_getter=lambda obj: obj.filetype,
        bulk_create_handler=_bulk_create_filetypes,
    ),
    "watcher_legit_domains": ListSectionConfig(
        section="watcher_legit_domains",
        model=WatcherLegitDomain,
        queryset_factory=_watcher_legit_queryset,
        value_getter=lambda obj: obj.domain.value if obj.domain else "",
        allow_delete=False,
    ),
    "watcher_monitored_domains": ListSectionConfig(
        section="watcher_monitored_domains",
        model=WatcherMonitoredDomain,
        queryset_factory=_watcher_monitored_queryset,
        value_getter=lambda obj: obj.domain.value if obj.domain else "",
        allow_delete=False,
    ),
    "ciso_users": ListSectionConfig(
        section="ciso_users",
        model=CISOProfile,
        queryset_factory=_ciso_queryset,
        value_getter=lambda obj: obj.user.username if obj.user else "",
        allow_delete=False,
    ),
}


# Service

class SettingsListSectionService:

    @staticmethod
    def get_config(section: str) -> ListSectionConfig:
        try:
            return SETTINGS_LIST_SECTIONS[section]
        except KeyError as exc:
            raise ValidationError({"section": "Invalid section."}) from exc

    @classmethod
    def list_items(cls, section: str) -> list[dict[str, Any]]:
        config = cls.get_config(section)
        # Only editable sections record who added a row. Read-only ones (Watcher,
        # ciso_users) either have no `user` or it is the subject, not the author.
        track_user = config.bulk_create_handler is not None
        return [
            {
                "id": str(obj.id),
                "value": config.value_getter(obj),
                "created_at": getattr(obj, config.created_at_attr, None),
                "added_by": obj.user.username if track_user and obj.user else None,
                **(config.extra_getter(obj) if config.extra_getter else {}),
            }
            for obj in config.get_queryset()
        ]

    @classmethod
    def history(cls, section: str) -> QuerySet:
        """Audit rows for an editable section, newest first."""
        config = cls.get_config(section)
        if config.bulk_create_handler is None:
            raise ValidationError({"section": "This section has no change history."})
        return ListChangeLog.objects.filter(section=section).order_by("-created_at", "-id")

    @staticmethod
    def _log(section: str, action: str, values: list[str], user: User) -> None:
        ListChangeLog.objects.bulk_create(
            ListChangeLog(
                section=section,
                value=v,
                action=action,
                user=user,
                username=user.get_username(),
            )
            for v in values
        )

    @classmethod
    @transaction.atomic
    def update_item(cls, section: str, item_id: str, changes: dict[str, Any], user: User) -> dict[str, Any]:
        """Change a patchable field of one row (audited: the history says who widened or narrowed an entry)."""
        config = cls.get_config(section)
        allowed = set(config.patchable)
        if not allowed:
            raise ValidationError({"section": "This section has no editable fields."})
        unknown = set(changes) - allowed
        if unknown or not changes:
            raise ValidationError({"detail": f"Editable fields: {', '.join(sorted(allowed))}."})
        obj = config.get_queryset().filter(id=item_id).first()
        if obj is None:
            raise NotFound("Not found.")
        for field, value in changes.items():
            setattr(obj, field, value)
        obj.save(update_fields=[*changes, "last_update"])
        label = ", ".join(f"{k}={'on' if v else 'off'}" if isinstance(v, bool) else f"{k}={v}" for k, v in changes.items())
        cls._log(section, "changed", [f"{config.value_getter(obj)} ({label})"], user)
        return {"id": str(obj.id), "value": config.value_getter(obj), **(config.extra_getter(obj) if config.extra_getter else {})}

    @classmethod
    @transaction.atomic
    def create_items(
        cls,
        section: str,
        values: list[str],
        user: User,
    ) -> CreateResult:
        """
        Create list entries and return a structured result:

            {
                "created":           [str, ...],   IDs of new entries
                "duplicates":        [str, ...],   values already in this list
                "watcher_conflicts": [str, ...],   values managed by Watcher
            }

        The view passes this dict directly to the frontend so it can show
        distinct messages for each category instead of a single generic notice.
        """
        config = cls.get_config(section)

        if config.bulk_create_handler is None:
            raise ValidationError({"section": "This section does not support creation."})

        result = config.bulk_create_handler(values, user)
        # `created` holds row IDs; log the values the list shows for them.
        if result["created"]:
            created = config.get_queryset().filter(id__in=result["created"])
            cls._log(section, "added", [config.value_getter(o) for o in created], user)
        return result

    @classmethod
    @transaction.atomic
    def delete_item(cls, section: str, item_id: str, user: User) -> str:
        config = cls.get_config(section)

        if not config.allow_delete:
            raise ValidationError({"section": "This section does not support deletion."})

        obj = config.get_queryset().filter(id=item_id).first()
        if obj is None:
            raise NotFound("Not found.")

        value = config.value_getter(obj)
        obj.delete()
        cls._log(section, "removed", [value], user)

        return str(item_id)
