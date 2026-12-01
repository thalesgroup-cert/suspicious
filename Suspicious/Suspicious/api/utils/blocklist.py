"""Indicators for a blocklist that proxies, DNS resolvers and firewalls poll.

An indicator is listed only when ALL of these hold:
  - it is itself judged malicious (its own ``ioc_level``), not merely present in a dangerous mail: a legitimate site linked
    from a phishing mail is never listed;
  - it belongs to a case created in the last ``days`` days that is STILL judged Dangerous: an analyst who corrects a case to
    Safe removes its indicators from the feed at the next poll, and an old indicator ages out;
  - it is not one the organisation protects: its own domains and their subdomains, allow-listed domains, IPs and hashes,
    campaign (phishing simulation) domains, public suffixes, private or reserved addresses.
The domain deny list (an administrator's own decision) is listed too.
"""
from __future__ import annotations

import ipaddress
import re
from datetime import timedelta

import tldextract
from django.utils import timezone

from case_handler.models import Case, Result
from connectors.contrib.misp.internal import (
    allow_listed_domains,
    allow_listed_hashes,
    allow_listed_ips,
    campaign_domains,
    company_domains,
    is_allow_listed,
    is_company_domain,
    url_host,
)
from settings.allow_lists import normalise_ip

try:  # present once the opt-in 'include subdomains' allow-list is merged; its entries are then honoured here too
    from settings.allow_lists import subdomain_allow_listed
except ImportError:  # pragma: no cover
    def subdomain_allow_listed(host) -> bool:
        return False

KINDS = ("domains", "urls", "ips", "hashes")
DEFAULT_DAYS, MAX_DAYS = 30, 90
DEFAULT_LIMIT, MAX_LIMIT = 50_000, 200_000
LEVELS = ("malicious", "dangerous")
MAX_VALUE = 2048
_UNSAFE = re.compile(r"[\s\x00-\x1f\x7f]")  # one indicator per line: a space or a newline would split or forge lines
# Private suffixes included: "github.io" or "blogspot.com" is a shared host, never one indicator to block.
_tld = tldextract.TLDExtract(cache_dir=None, suffix_list_urls=(), fallback_to_snapshot=True, include_psl_private_domains=True)

# kind -> (model path, value field, the three places a case holds that observable)
_SOURCES = {
    "urls": ("url_process.models.URL", "address",
             ("nonFileIocs__url_id", "observable_group__artifacts__url_id", "fileOrMail__mail__mail_artifacts__artifactIsUrl__url_id")),
    "domains": ("domain_process.models.Domain", "value",
                ("observable_group__artifacts__domain_id", "fileOrMail__mail__mail_artifacts__artifactIsDomain__domain_id")),
    "ips": ("ip_process.models.IP", "address",
            ("nonFileIocs__ip_id", "observable_group__artifacts__ip_id", "fileOrMail__mail__mail_artifacts__artifactIsIp__ip_id")),
    "hashes": ("hash_process.models.Hash", "value",
               ("nonFileIocs__hash_id", "observable_group__artifacts__hash_id", "fileOrMail__mail__mail_artifacts__artifactIsHash__hash_id")),
}


def _model(path: str):
    from importlib import import_module

    module, _, name = path.rpartition(".")
    return getattr(import_module(module), name)


class _Protected:
    """What the organisation never wants blocked, loaded once per request."""

    def __init__(self) -> None:
        self.company = company_domains()
        self.campaign = campaign_domains()
        self.allow = allow_listed_domains()
        self.ips = allow_listed_ips()
        self.hashes = allow_listed_hashes()

    def domain(self, host: str) -> bool:
        host = (host or "").strip().lower().rstrip(".")
        if not host or is_company_domain(host, self.company) or is_company_domain(host, self.campaign):
            return True
        if is_allow_listed(host, self.allow) or subdomain_allow_listed(host):
            return True
        ext = _tld(host)
        return not ext.domain or (not ext.suffix and "." not in host)  # a public suffix itself, or one bare label

    def ip(self, address: str) -> bool:
        try:
            ip = ipaddress.ip_address((address or "").strip().strip("[]"))
        except ValueError:
            return True
        return not ip.is_global or normalise_ip(address) in self.ips


def _case_ids(since):
    return Case.objects.filter(results=Result.DANGEROUS, creation_date__gte=since)


def _values(kind: str, since):
    model_path, field, paths = _SOURCES[kind]
    cases = _case_ids(since)
    query = None
    from django.db.models import Q

    for path in paths:
        ids = cases.filter(**{f"{path.removesuffix('_id')}__isnull": False}).values(path)
        q = Q(pk__in=ids)
        query = q if query is None else query | q
    return _model(model_path).objects.filter(query, ioc_level__in=LEVELS).values_list(field, flat=True).distinct()


def _clean(value) -> str | None:
    text = (value or "").strip()
    return text if text and len(text) <= MAX_VALUE and not _UNSAFE.search(text) else None


def indicators(kind: str, days: int = DEFAULT_DAYS, limit: int = DEFAULT_LIMIT) -> list[str]:
    """The sorted, de-duplicated values of one kind. Raises KeyError for an unknown kind."""
    if kind not in KINDS:
        raise KeyError(kind)
    since = timezone.now() - timedelta(days=days)
    protected = _Protected()
    out: set[str] = set()
    for raw in _values(kind, since).iterator(chunk_size=2000):
        value = _clean(raw)
        if value is None:
            continue
        if kind == "domains":
            value = value.lower().rstrip(".")
            if protected.domain(value):
                continue
        elif kind == "urls":
            host = url_host(value)
            if not host or (protected.ip(host) if _is_ip(host) else protected.domain(host)):
                continue
        elif kind == "ips":
            if protected.ip(value):
                continue
            value = normalise_ip(value)
        else:  # hashes
            value = value.lower()
            if value in protected.hashes:
                continue
        out.add(value)
    if kind == "domains":
        from settings.models import DenyListDomain

        for raw in DenyListDomain.objects.values_list("domain__value", flat=True):
            value = _clean(raw)
            if value and not protected.domain(value.lower().rstrip(".")):
                out.add(value.lower().rstrip("."))
    return sorted(out)[:limit]


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False
