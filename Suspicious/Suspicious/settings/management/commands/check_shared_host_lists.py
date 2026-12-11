"""List allow and deny entries that are a shared-hosting platform (a PRIVATE public-suffix entry such as github.io).

    python manage.py check_shared_host_lists

Domains are matched by their registrable name, and every tenant of a free host (alice.github.io) is its own domain. An
entry for the platform itself no longer covers its tenants: on an allow-list that is the safer direction, but the entry
is probably not doing what its author meant, and on a deny-list it blocks nothing. Read-only; exit code 1 if any is found.
"""
from __future__ import annotations

import tldextract
from django.core.management.base import BaseCommand

from settings.models import AllowListDomain, CampaignDomainAllowList, DenyListDomain

_SNAPSHOT = dict(cache_dir=None, suffix_list_urls=(), fallback_to_snapshot=True)
_icann = tldextract.TLDExtract(**_SNAPSHOT)
_all = tldextract.TLDExtract(include_psl_private_domains=True, **_SNAPSHOT)


def is_shared_host(value: str) -> bool:
    """True when ``value`` is itself a private suffix (github.io, pages.dev), not a name under one."""
    value = (value or "").strip().lower().rstrip(".")
    if not value:
        return False
    private, icann = _all(value), _icann(value)
    return bool(private.suffix) and not private.domain and not private.subdomain and bool(icann.domain)


class Command(BaseCommand):
    help = "List allow and deny entries that are a shared-hosting platform such as github.io or pages.dev."

    def handle(self, *args, **options):
        found = 0
        for model in (AllowListDomain, DenyListDomain, CampaignDomainAllowList):
            for row in model.objects.select_related("domain").exclude(domain__isnull=True):
                if is_shared_host(row.domain.value):
                    found += 1
                    self.stdout.write(f"{model.__name__}: {row.domain.value} (id {row.pk})")
        if not found:
            self.stdout.write(self.style.SUCCESS("No entry is a shared-hosting platform."))
            return
        self.stdout.write(self.style.WARNING(
            f"{found} entr{'y' if found == 1 else 'ies'}: a platform entry no longer covers its tenants. "
            "Replace it with the tenant names you mean, or remove it."))
        raise SystemExit(1)
