"""The extractor in the mail pipeline: the setting, what goes on to analysis, and what is saved."""
from __future__ import annotations

import hashlib
from dataclasses import replace
from datetime import timedelta
from functools import cached_property
from urllib.parse import urlsplit

from django.db import transaction
from django.utils import timezone

from ioc_extract.extract import ANALYZE, VERSION, Finding, Result, extract
from ioc_extract.models import Indicator, Review, Sighting
from mail_feeder.utils.user_creation.creation import UserCreationService, _own_domains
from url_process.url_utils.url_handler import URLHandler
from settings.allow_lists import normalise_ip, parent_domains
from settings.config import get_config
from settings.models import (AllowListDomain, AllowListFile, AllowListIp, CampaignDomainAllowList, DenyListDomain,
                             WatcherLegitDomain, WatcherMonitoredDomain)

DATA_TYPES = {"url": "url", "domain": "domain", "ipv4": "ip", "ipv6": "ip", "md5": "hash", "sha1": "hash",
              "sha256": "hash", "email": "mail"}


def mode() -> str:
    """``ioc.extractor``: ``new`` uses this extractor, ``record`` only saves what it finds; anything else is ``old``."""
    value = str(get_config("ioc.extractor", "old")).strip().lower()
    return value if value in ("record", "new") else "old"


def enabled() -> bool:
    """This extractor decides what is analyzed."""
    return mode() == "new"


def saves() -> bool:
    """Its findings are kept."""
    return mode() != "old"


class AllowLists:
    """The allow lists as analysis applies them, read once per mail: a mail can name thousands of values."""

    @cached_property
    def overridden(self) -> set[str]:
        """Domains never treated as allow-listed, as settings.allow_lists.overrides_allow_list says."""
        return _names(value for model in (DenyListDomain, WatcherMonitoredDomain, CampaignDomainAllowList)
                      for value in model.objects.values_list("domain__value", flat=True))

    @cached_property
    def domains(self) -> tuple[set[str], set[str]]:
        """(listed exactly, listed with their subdomains)."""
        rows = list(AllowListDomain.objects.values_list("domain__value", "include_subdomains"))
        legit = WatcherLegitDomain.objects.values_list("domain__value", flat=True)
        exact = _names(value for value, _ in rows) | _names(legit)
        return exact - self.overridden, _names(value for value, wide in rows if wide) - self.overridden

    @cached_property
    def ips(self) -> set[str]:
        return set(AllowListIp.objects.values_list("ip__address", flat=True))

    @cached_property
    def hashes(self) -> set[str]:
        return {v.lower() for v in AllowListFile.objects.values_list("linked_file_hash__value", flat=True) if v}

    def __call__(self, kind: str, value: str) -> bool:
        if kind in ("ipv4", "ipv6"):
            return normalise_ip(value) in self.ips
        if kind in ("md5", "sha1", "sha256"):
            return value.lower() in self.hashes
        if kind == "url":
            address = URLHandler.public_address(value)
            if address:
                return address in self.ips
            host = urlsplit(value).netloc.lower().removeprefix("www.")  # as analysis reads it, port and all
        else:
            host = value.rsplit("@", 1)[-1].lower()
        exact, wide = self.domains
        return host not in self.overridden and (host in exact or any(p in wide for p in parent_domains(host)))


def _names(values) -> set[str]:
    return {value.lower() for value in values if value}


def _clean(finding: Finding) -> Finding:
    """No lone surrogate and no NUL: a database takes neither."""
    value, raw = (text.encode("utf-8", "replace").decode().replace("\x00", "\ufffd")
                  for text in (finding.value, finding.raw))
    return replace(finding, value=value, raw=raw)


def _deny_wins(finding: Finding, lists: AllowLists) -> Finding:
    """A deny-listed or monitored name is analyzed, also under one of our own domains."""
    if finding.reason != "own domain":
        return finding
    value = finding.value
    host = (urlsplit(value).hostname or "") if finding.kind == "url" else value.rsplit("@", 1)[-1].lower()
    if not {host, *parent_domains(host)} & lists.overridden:
        return finding
    return replace(finding, decision=ANALYZE, reason="")


def run(raw: bytes, qr_texts=()) -> Result:
    lists = AllowLists()
    result = extract(raw, own_domains=_own_domains(), allowed=lists, qr_texts=qr_texts)
    result.findings = [_deny_wins(_clean(f), lists) for f in result.findings]
    return result


def without_company_addresses(artifacts_list: list) -> list:
    """For the old reading, when the new extractor is on: it must not create accounts either."""
    company = UserCreationService().email_validator
    return [a for a in artifacts_list if not (a.dataType == "mail" and company.is_company_email(a.data).is_valid)]


def artifacts(result: Result) -> list[tuple[str, str, list[str]]]:
    """(data type, value, places) of what goes on to the case. Allow-listed values go too, as before:
    the case shows them and analysis skips them."""
    places: dict[tuple[str, str], list[str]] = {}
    for f in result.findings:
        if f.kind in DATA_TYPES and (f.decision == ANALYZE or f.reason == "allow-listed"):
            places.setdefault((f.kind, f.value), []).append(f.place)
    company = UserCreationService().email_validator
    return [(DATA_TYPES[kind], value, seen) for (kind, value), seen in places.items()
            # a company address sent on becomes a user account: never on the word of a mail
            if not (kind == "email" and company.is_company_email(value).is_valid)]


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()


def _indicators(findings: list[Finding]) -> dict[tuple[str, str], int]:
    wanted = {(f.kind, _digest(f.value)): f.value for f in findings}
    Indicator.objects.bulk_create(
        [Indicator(kind=kind, value=value, value_sha256=sha) for (kind, sha), value in wanted.items()],
        ignore_conflicts=True)
    # kind first: it is what the unique index starts with
    rows = Indicator.objects.filter(kind__in={kind for kind, _ in wanted}, value_sha256__in=[sha for _, sha in wanted])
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
    web = [t for t in texts if t.lower().startswith(("http://", "https://"))]  # what the pipeline sends on
    sent = [f if f.kind == "url" or f.decision != ANALYZE else replace(f, decision="record")
            for f in run(b"", qr_texts=web).findings]
    seen = {(f.kind, f.value) for f in sent}
    rest = run(b"", qr_texts=[t for t in texts if t not in web]).findings
    save(mail, sent + [replace(f, decision="record" if f.decision == ANALYZE else f.decision)
                       for f in rest if (f.kind, f.value) not in seen], qr=True)


_RANK = {"analyze": 0, "record": 1, "rejected": 2}  # a value seen in several places takes the strongest


def rows(mail) -> list[dict]:
    """One line per value found in the mail, with the analyst's mark."""
    real = dict(Review.objects.filter(mail=mail).values_list("indicator_id", "real"))
    found: dict[int, dict] = {}
    for sighting in Sighting.objects.filter(mail=mail).select_related("indicator").order_by("pk"):
        indicator = sighting.indicator
        row = found.setdefault(indicator.pk, {
            "id": indicator.pk, "kind": indicator.kind, "value": indicator.value, "places": set(),
            "decision": sighting.decision, "reason": sighting.reason, "real": real.get(indicator.pk)})
        row["places"].add(sighting.place)
        if _RANK.get(sighting.decision, 2) < _RANK.get(row["decision"], 2):
            row["decision"], row["reason"] = sighting.decision, sighting.reason
    for row in found.values():
        row["places"] = sorted(row["places"])
        if row["decision"] != "rejected":
            row["reason"] = ""
    return sorted(found.values(), key=lambda r: (_RANK.get(r["decision"], 2), r["kind"], r["value"]))


def review(mail, indicator_id: int, real: bool | None, user) -> bool:
    """Set or (``None``) clear a mark. False when the mail has no such value."""
    if not Sighting.objects.filter(mail=mail, indicator_id=indicator_id).exists():
        return False
    if real is None:
        Review.objects.filter(mail=mail, indicator_id=indicator_id).delete()
    else:
        Review.objects.update_or_create(mail=mail, indicator_id=indicator_id,
                                        defaults={"real": real, "reviewer": user})
    return True


def purge_orphans() -> int:
    # not the ones just seen: a worker may be about to link them
    old = timezone.now() - timedelta(days=1)
    return Indicator.objects.filter(sightings__isnull=True, reviews__isnull=True, last_seen__lt=old).delete()[0]
