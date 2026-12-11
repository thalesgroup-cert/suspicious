"""Allow-list lookups shared by job launch, scoring and the MISP connector."""
import ipaddress

from settings.models import AllowListDomain, AllowListIp, CampaignDomainAllowList, DenyListDomain, WatcherMonitoredDomain


def normalise_ip(address) -> str:
    """Compressed form, so '0:0:0:0:0:0:0:1' and '::1' compare equal.
    Unparseable input comes back stripped (it simply will not match)."""
    value = (address or "").strip()
    try:
        return ipaddress.ip_address(value).compressed
    except ValueError:
        return value


def is_ip_allow_listed(address) -> bool:
    return AllowListIp.objects.filter(ip__address=normalise_ip(address)).exists()


def overrides_allow_list(domain) -> bool:
    """Deny-listed, Watcher-monitored and campaign domains are never treated as allow-listed."""
    if domain is None:
        return False
    return (DenyListDomain.objects.filter(domain=domain).exists()
            or WatcherMonitoredDomain.objects.filter(domain=domain).exists()
            or CampaignDomainAllowList.objects.filter(domain=domain).exists())



def parent_domains(host) -> list[str]:
    """Parents of a host, nearest first, never a bare TLD: a.b.example.com -> [b.example.com, example.com]."""
    labels = (host or "").strip().lower().rstrip(".").split(".")
    return [".".join(labels[i:]) for i in range(1, len(labels) - 1)]


def subdomain_allow_listed(host) -> bool:
    """True when a parent of ``host`` is allow-listed with "include subdomains" and is not overridden.

    Only entries that opted in count; the host's own entry is the exact-match path of each caller."""
    parents = parent_domains(host)
    if not parents:
        return False
    entries = AllowListDomain.objects.filter(include_subdomains=True, domain__value__in=parents).select_related("domain")
    return any(not overrides_allow_list(e.domain) for e in entries)


# Watcher rates each monitored site 1 (Unknown), 2 (Suspicious, not harmful), 3 and 4 (likely harmful), 5 and 6 (Malicious).
# Ratings 1 and 2 are Watcher keeping an eye on a domain, not a finding: they never deny a link by themselves. A site with no
# rating (an older Watcher, a hand-made row) is still denied, as before.
WATCHER_NOT_DENIED = (1, 2)


def watcher_denies(payload) -> bool:
    rating = (payload or {}).get("legitimacy") if isinstance(payload, dict) else None
    return not (isinstance(rating, int) and not isinstance(rating, bool) and rating in WATCHER_NOT_DENIED)


def is_watcher_denied(domain) -> bool:
    """True when Watcher monitors this domain and rates it as a threat (or does not rate it)."""
    if domain is None:
        return False
    rows = WatcherMonitoredDomain.objects.filter(domain=domain).values_list("raw_payload", flat=True)
    return any(watcher_denies(p) for p in rows)


def watcher_denied_values() -> set:
    """The domain names Watcher monitors and rates as a threat (or does not rate)."""
    rows = WatcherMonitoredDomain.objects.filter(domain__value__isnull=False).values_list("domain__value", "raw_payload")
    return {value for value, payload in rows if watcher_denies(payload)}
