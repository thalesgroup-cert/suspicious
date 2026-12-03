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
