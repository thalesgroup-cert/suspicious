"""Links whose visible text names one site while the link goes to another.

Only a link whose text itself looks like a web address is judged ("Click here" is normal). Links rewritten by a mail
security gateway are first decoded to the original address; one that cannot be decoded is skipped, never reported,
because every link of a protected mailbox points at the gateway.
"""
from __future__ import annotations

import re
from itertools import islice
from urllib.parse import parse_qs, unquote, urlsplit

import tldextract
from bs4 import BeautifulSoup

MAX_LINKS = 100
_HEAD = 300  # of a link's text: room for a scheme, "www.", the longest hostname and a port
_MAX_HOST = 253
# Private suffixes included: alice.github.io and bob.github.io are different sites.
_tld = tldextract.TLDExtract(cache_dir=None, suffix_list_urls=(), fallback_to_snapshot=True, include_psl_private_domains=True)
_ADDRESS = re.compile(r"^(?:https?://)?(?:www\.)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?::\d+)?(?:[/?#]\S*)?$", re.IGNORECASE)


def _registrable(host: str) -> str:
    ext = _tld(host)
    if ext.suffix:
        return ext.top_domain_under_public_suffix.lower()
    return ".".join(host.lower().split(".")[-2:])


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _is_gateway(host: str) -> bool:
    return (host.endswith(".safelinks.protection.outlook.com") or host in ("urldefense.com", "urldefense.proofpoint.com")
            or host == "secure-web.cisco.com" or host == "linkprotect.cudasvc.com"
            or (host.startswith("protect") and host.endswith(".mimecast.com")))


def unwrap(url: str) -> str | None:
    """The original address behind a gateway-rewritten link; the url itself when it is not rewritten;
    None when it is rewritten but cannot be decoded here."""
    host = _host(url)
    if not _is_gateway(host):
        return url
    parts = urlsplit(url)
    query = parse_qs(parts.query)
    candidate = None
    if host.endswith(".safelinks.protection.outlook.com"):
        candidate = (query.get("url") or [None])[0]
    elif host.startswith("urldefense"):
        m = re.match(r"^/v3/__(.+?)__;", parts.path + ("?" + parts.query if parts.query else ""))
        if m:
            candidate = m.group(1)
        elif query.get("u"):  # v2: "-" stands for "%", "_" for "/"
            candidate = unquote(query["u"][0].replace("-", "%").replace("_", "/"))
    elif host == "linkprotect.cudasvc.com":
        candidate = (query.get("a") or [None])[0]
    elif host == "secure-web.cisco.com":
        segments = [s for s in parts.path.split("/") if s]
        candidate = unquote(segments[1]) if len(segments) >= 2 else None
    if candidate and re.match(r"^https?://", candidate, re.IGNORECASE):
        return candidate
    return None


def find_link_mismatches(html: str, limit: int = MAX_LINKS) -> list[dict[str, str]]:
    """[{"shown": text, "target": address}] for each link showing one site and going to another.
    Never raises: a mail that cannot be parsed has no mismatches, and the rest of the ingest goes on."""
    try:
        return [found for _, _, found in _find(html, limit)]
    except Exception:  # noqa: BLE001
        return []


def _find(html: str, limit: int) -> list[tuple[str, str, dict[str, str]]]:
    """(shown host, target host, what is stored) for each mismatch; raises on what it cannot parse."""
    out: list[tuple[str, str, dict[str, str]]] = []
    seen: set[tuple[str, str]] = set()
    for a in BeautifulSoup(html or "", "html.parser").find_all("a", href=True, limit=limit):
        href = (a["href"] or "").strip()
        if not re.match(r"^https?://", href, re.IGNORECASE):
            continue
        # Unclosed <a> tags nest, so a body can give each of them all the text that follows. Two strings are enough (a
        # second one puts a space in the text, which is then no address), and only the head of the text is matched.
        strings = list(islice(a.stripped_strings, 2))
        shown = strings[0][:_HEAD] if len(strings) == 1 else ""
        m = _ADDRESS.match(shown)
        if not m or len(m.group(1)) > _MAX_HOST:
            continue
        target = unwrap(href)
        if target is None:
            continue
        target_host = _host(target)
        if not target_host or _registrable(m.group(1)) == _registrable(target_host):
            continue
        key = (shown.lower(), target)
        if key not in seen:
            seen.add(key)
            out.append((m.group(1), target_host, {"shown": shown[:200], "target": target[:500]}))
    return out
