"""Facts about a URL that can be read from the URL alone, as points. Pure: no network, no database.

Each fact belongs to a group and a group has a cap, so facts that tend to come together count once. The points are a
starting proposal (about ten points make the odds ten times larger), to be checked against real cases before anything
counts. Nothing here says a URL is safe.
"""
from __future__ import annotations

import base64
import binascii
import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

import tldextract

_free = tldextract.TLDExtract(cache_dir=None, suffix_list_urls=(), fallback_to_snapshot=True, include_psl_private_domains=True)

MAX_DEPTH = 3
MAX_URL = 4096
MIN_BRAND = 5  # a shorter company label ("ibm") is too common inside other words

GROUP_CAPS = {"obfuscation": 15, "host": 12, "brand": 10, "target": 6}
NESTED_CAP = 12  # the points an inner URL can add to its outer one

# Hosts that hand out a name to anyone and are often pointed at a home or a throwaway machine.
DYNAMIC_DNS = frozenset({
    "duckdns.org", "no-ip.com", "no-ip.org", "no-ip.biz", "ddns.net", "hopto.org", "zapto.org", "serveo.net", "myftp.org",
    "sytes.net", "servegame.com", "redirectme.net", "freeddns.org", "dynu.net", "dyndns.org", "dnsalias.com",
})
_SLASHES = "∕⁄／⧸╱∖＼"  # characters that look like "/" or "\" in a host
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]{1,64}(?:@|%40)[A-Za-z0-9.-]{1,255}\.[A-Za-z]{2,}")
_B64 = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_INNER = re.compile(r"https?(?::|%3[Aa])(?:/|%2[Ff]){2}[^\s&#]+", re.IGNORECASE)


@dataclass(frozen=True)
class Fact:
    key: str
    group: str
    points: int
    note: str


def _disguised_ip(host: str) -> bool:
    """A host written as one number, short dotted form, hex or octal: a browser still reads it as an address."""
    if re.fullmatch(r"0[xX][0-9a-fA-F]+|\d{8,10}", host):
        return True
    parts = host.split(".")
    if not 2 <= len(parts) <= 4 or not all(re.fullmatch(r"0[xX][0-9a-fA-F]+|\d+", p) for p in parts):
        return False
    plain = len(parts) == 4 and all(p.isdigit() and not (len(p) > 1 and p.startswith("0")) for p in parts)
    return not plain


def _email_in(text: str) -> bool:
    if _EMAIL.search(text):
        return True
    for chunk in _B64.findall(text):
        try:
            raw = base64.urlsafe_b64decode(chunk.replace("+", "-").replace("/", "_") + "=" * (-len(chunk) % 4))
        except (binascii.Error, ValueError):
            continue
        if _EMAIL.search(raw.decode("utf-8", "ignore")):
            return True
    return False


def _brand_labels(company: frozenset[str]) -> dict[str, str]:
    out = {}
    for domain in company:
        reg = _free(domain)
        if reg.domain and len(reg.domain) >= MIN_BRAND:
            out[reg.domain.lower()] = reg.top_domain_under_public_suffix.lower()
    return out


def _outer_facts(url: str, company: frozenset[str], brands: frozenset[str]) -> list[Fact]:
    facts: list[Fact] = []
    try:
        parts = urlsplit(url if "//" in url else f"//{url}")
        host = (parts.hostname or "").lower().rstrip(".")
    except ValueError:
        return facts
    netloc = parts.netloc
    authority = unquote(netloc)
    if "@" in netloc:
        userinfo = netloc.rsplit("@", 1)[0]
        if "." in unquote(userinfo):
            facts.append(Fact("userinfo_domain", "obfuscation", 12, "a domain-like name before the @, the real host is after it"))
    if any(c in authority for c in _SLASHES):
        facts.append(Fact("lookalike_slash", "obfuscation", 12, "a character that looks like a slash inside the host"))
    if host:
        try:
            ipaddress.ip_address(host.strip("[]"))
            facts.append(Fact("ip_host", "host", 6, "the host is a bare IP address"))
        except ValueError:
            if _disguised_ip(host):
                facts.append(Fact("ip_host_disguised", "obfuscation", 10, "the host is an address written as a number, in hex or in octal"))
        ext = _free(host)
        if ext.is_private and ext.domain:
            facts.append(Fact("free_hosting", "host", 4, f"a site on a host anyone can register under ({ext.suffix})"))
        if ext.suffix.lower() in DYNAMIC_DNS or ext.registered_domain.lower() in DYNAMIC_DNS:
            facts.append(Fact("dynamic_dns", "host", 6, "a dynamic DNS name"))
        mine = {d.lower() for d in company}
        registered = ext.registered_domain.lower()
        if (mine or brands) and registered not in mine:
            subdomains = host[: -len(registered)] if registered and host.endswith(registered) else host
            labels = {**{b: "" for b in brands}, **_brand_labels(frozenset(mine))}
            for label, reg in labels.items():
                if label in subdomains.replace("-", ".") or label in ext.domain.lower():
                    facts.append(Fact("brand_on_other_host", "brand", 10, f"the name {label} appears on a host that is not {reg or 'one of ours'}"))
                    break
    rest = unquote(parts.path or "") + "?" + unquote(parts.query or "") + "#" + unquote(parts.fragment or "")
    if _email_in(rest) or _email_in((parts.path or "") + (parts.query or "") + (parts.fragment or "")):
        facts.append(Fact("address_in_url", "target", 6, "an email address, plain or encoded, is part of the link"))
    return facts


def _inner_url(url: str) -> str | None:
    try:
        parts = urlsplit(url if "//" in url else f"//{url}")
    except ValueError:
        return None
    tail = f"{parts.path}?{parts.query}#{parts.fragment}"
    for candidate in (tail, unquote(tail), unquote(unquote(tail))):
        m = _INNER.search(candidate)
        if m:
            return unquote(m.group(0))
    return None


def evaluate(url: str, company: frozenset[str] = frozenset(), brands: frozenset[str] = frozenset(), _depth: int = 0) -> list[Fact]:
    """Every fact found in ``url`` and in the URLs hidden inside it, up to three layers deep."""
    if not url or len(url) > MAX_URL:
        return []
    facts = _outer_facts(url, company, brands)
    if _depth < MAX_DEPTH:
        inner = _inner_url(url)
        if inner and inner != url:
            nested = evaluate(inner, company, brands, _depth + 1)
            for f in nested:
                facts.append(Fact(f"inner_{f.key}", "nested", min(f.points, NESTED_CAP), f"in a URL inside the link: {f.note}"))
    return facts


def total(facts: list[Fact]) -> int:
    """The points of a set of facts: each group counts up to its cap, so correlated facts count once."""
    sums: dict[str, int] = {}
    for f in facts:
        sums[f.group] = sums.get(f.group, 0) + f.points
    return sum(min(v, GROUP_CAPS.get(g, NESTED_CAP)) for g, v in sums.items())
