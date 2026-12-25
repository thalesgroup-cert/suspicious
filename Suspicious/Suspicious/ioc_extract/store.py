"""The extractor in the mail pipeline: the setting, what goes on to analysis, and what is saved."""
from __future__ import annotations

import hashlib
from urllib.parse import urlsplit

from django.db import transaction
from django.utils import timezone

from domain_process.models import Domain
from ioc_extract.extract import ANALYZE, VERSION, Finding, Result, extract
from ioc_extract.models import Indicator, Sighting
from mail_feeder.utils.user_creation.creation import UserCreationService, _own_domains
from mail_feeder.mail_utils.meioc import tldcache
from settings.allow_lists import is_ip_allow_listed, overrides_allow_list, subdomain_allow_listed
from settings.config import get_config
from settings.models import AllowListDomain, AllowListFile, WatcherLegitDomain

DATA_TYPES = {"url": "url", "domain": "domain", "ipv4": "ip", "ipv6": "ip", "md5": "hash", "sha1": "hash",
              "sha256": "hash", "email": "mail"}
_SENDER_PLACES = {"from", "reply-to", "return-path", "sender"}


def enabled() -> bool:
    """``ioc.extractor``: ``new`` uses this extractor; anything else keeps the old one."""
    return str(get_config("ioc.extractor", "old")).strip().lower() == "new"


def allowed(kind: str, value: str) -> bool:
    """The allow lists, as analysis applies them."""
    if kind in ("ipv4", "ipv6"):
        return is_ip_allow_listed(value)
    if kind in ("md5", "sha1", "sha256"):
        return AllowListFile.objects.filter(linked_file_hash__value__iexact=value).exists()
    host = {"url": lambda: urlsplit(value).hostname or "", "email": lambda: value.rsplit("@", 1)[-1]}.get(
        kind, lambda: value)().lower()
    for domain in Domain.objects.filter(value__in={host, tldcache(host).registered_domain} - {""}):
        if (AllowListDomain.objects.filter(domain=domain).exists()
                or WatcherLegitDomain.objects.filter(domain=domain).exists()) and not overrides_allow_list(domain):
            return True
    return subdomain_allow_listed(host)


def run(raw: bytes, qr_texts=()) -> Result:
    return extract(raw, own_domains=_own_domains(), allowed=allowed, qr_texts=qr_texts)


def artifacts(result: Result) -> list[tuple[str, str, list[str]]]:
    """(data type, value, places) of what goes on to the case. Allow-listed values go too, as before:
    the case shows them and analysis skips them."""
    places: dict[tuple[str, str], list[str]] = {}
    for f in result.findings:
        if f.kind in DATA_TYPES and (f.decision == ANALYZE or f.reason == "allow-listed"):
            places.setdefault((f.kind, f.value), []).append(f.place)
    company = UserCreationService().email_validator
    return [(DATA_TYPES[kind], value, seen) for (kind, value), seen in places.items()
            # a company address becomes a user account: never on the word of a sender header
            if not (kind == "email" and set(seen) <= _SENDER_PLACES and company.is_company_email(value).is_valid)]


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()


def _indicators(findings: list[Finding]) -> dict[tuple[str, str], int]:
    wanted = {(f.kind, _digest(f.value)): f.value for f in findings}
    Indicator.objects.bulk_create(
        [Indicator(kind=kind, value=value, value_sha256=sha) for (kind, sha), value in wanted.items()],
        ignore_conflicts=True)
    rows = Indicator.objects.filter(value_sha256__in=[sha for _, sha in wanted])
    rows.update(last_seen=timezone.now())
    return {(kind, sha): pk for pk, kind, sha in rows.values_list("pk", "kind", "value_sha256")}


@transaction.atomic
def save(mail, findings: list[Finding], *, qr: bool = False) -> None:
    """Replace the mail's sightings: those of its QR codes, or all the others."""
    kept = Sighting.objects.filter(mail=mail)
    (kept.filter(place="qr") if qr else kept.exclude(place="qr")).delete()
    ids = _indicators(findings)
    Sighting.objects.bulk_create([
        Sighting(indicator_id=ids[f.kind, _digest(f.value)], mail=mail, place=f.place[:20], raw=f.raw[:2048],
                 decision=f.decision, reason=f.reason, extractor_version=VERSION)
        for f in findings])


def save_qr(mail, texts) -> None:
    save(mail, run(b"", qr_texts=texts).findings, qr=True)


def purge_orphans() -> int:
    return Indicator.objects.filter(sightings__isnull=True).delete()[0]
