"""Look-alike checks of a domain against the organisation's own domains. Pure and local: nothing leaves the platform."""
from __future__ import annotations

import ipaddress
import unicodedata
from dataclasses import dataclass

import tldextract

# include_psl_private_domains: alice.github.io is its own registrable domain, not github.io (every tenant of a free host
# would otherwise be the platform: allow-list entries, look-alike checks and the company-domain skip all key on this)
_tld = tldextract.TLDExtract(cache_dir=None, suffix_list_urls=(), fallback_to_snapshot=True, include_psl_private_domains=True)
MAX_HOST = 253
MIN_LABEL = 5  # shorter names ("ibm", "hp") are too short to tell look-alikes from other companies

# Letters and digits that pass for another letter. Cyrillic and Greek lowercase forms first, then Latin tricks.
_CONFUSABLE = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "l", "ј": "j", "ѕ": "s", "ԁ": "d",
    "ɡ": "g", "ο": "o", "α": "a", "ν": "v", "ρ": "p", "ι": "l", "κ": "k", "τ": "t",
    "0": "o", "1": "l", "i": "l", "5": "s",
})
_MULTI = (("rn", "m"), ("vv", "w"), ("cl", "d"))


@dataclass(frozen=True)
class Registrable:
    label: str  # "corp" of corp.example.co.uk
    suffix: str  # "co.uk"

    @property
    def domain(self) -> str:
        return f"{self.label}.{self.suffix}" if self.suffix else self.label


def registrable(host: str) -> Registrable | None:
    """The registered label and public suffix of a host; None for an IP address, an empty or an over-long name."""
    host = (host or "").strip().lower().rstrip(".")
    if not host or len(host) > MAX_HOST:
        return None
    try:
        ipaddress.ip_address(host.strip("[]"))
        return None
    except ValueError:
        pass
    try:
        host = host.encode("ascii").decode("idna") if "xn--" in host else host
    except UnicodeError:
        return None
    ext = _tld(host)
    if ext.suffix and ext.domain:
        return Registrable(ext.domain, ext.suffix)
    labels = host.split(".")  # an unknown top-level domain (.test, .corp): the last two labels
    return Registrable(labels[-2], labels[-1]) if len(labels) >= 2 and all(labels[-2:]) else None


def skeleton(label: str) -> str:
    """The label as the eye reads it: accents and look-alike characters folded, hyphens dropped."""
    text = unicodedata.normalize("NFKD", unicodedata.normalize("NFKC", label.lower()))
    text = "".join(c for c in text if not unicodedata.combining(c)).translate(_CONFUSABLE).replace("-", "")
    for pair, plain in _MULTI:
        text = text.replace(pair, plain)
    return text


def distance(a: str, b: str, limit: int = 2) -> int:
    """Damerau-Levenshtein distance (an adjacent swap costs 1), or limit + 1 when it is larger than ``limit``."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev2, prev = None, list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            best = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if prev2 is not None and i > 1 and j > 1 and ca == b[j - 2] and a[i - 2] == cb:
                best = min(best, prev2[j - 2] + 1)
            cur.append(best)
        prev2, prev = prev, cur
    return min(prev[-1], limit + 1)


@dataclass(frozen=True)
class Lookalike:
    kind: str  # other_tld | lookalike_characters | close_spelling | contains_company_name
    company: str  # the company domain it resembles


def find_lookalike(host: str, company_domains) -> Lookalike | None:
    """The first way ``host`` imitates one of ``company_domains``, or None. An exact company domain, one of its
    subdomains and a name too short to judge are never reported."""
    cand = registrable(host)
    if cand is None or len(cand.label) < 3:
        return None
    ours = [r for r in (registrable(d) for d in company_domains) if r is not None and len(r.label) >= MIN_LABEL]
    if any(cand == r for r in ours):
        return None  # the company's own domain, or a subdomain of it
    cand_skel = skeleton(cand.label)
    for r in sorted(ours, key=lambda r: r.domain):
        if cand.label == r.label:
            return Lookalike("other_tld", r.domain)
    for r in sorted(ours, key=lambda r: r.domain):
        if cand_skel == skeleton(r.label) and cand.label != r.label:
            return Lookalike("lookalike_characters", r.domain)
    for r in sorted(ours, key=lambda r: r.domain):
        limit = 2 if len(r.label) >= 10 else 1
        if distance(cand.label, r.label, limit) <= limit or distance(cand_skel, skeleton(r.label), limit) <= limit:
            return Lookalike("close_spelling", r.domain)
    for r in sorted(ours, key=lambda r: r.domain):
        tokens = cand.label.split("-")
        if len(r.label) >= 8 and r.label in tokens and cand.label != r.label:
            return Lookalike("contains_company_name", r.domain)
    return None
